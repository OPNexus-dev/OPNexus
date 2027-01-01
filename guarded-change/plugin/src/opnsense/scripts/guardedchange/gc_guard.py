#!/usr/local/bin/python3
"""Guarded Change: local rollback guard for exactly ONE change of one change type (gc_types.py; the alpha type is "rule":
one MVC filter rule, add or set - gc_type_rule.py). This module is the life cycle, the same for every type.

Commands (JSON in/out; gc_api.py maps the authenticated OPNsense API onto them)
  arm      <spec.json>      journal + two dead-men + readiness proof; nothing is changed yet
  apply    --op-id ID       only from state armed, re-runs the preflight, applies, proves it in pf
  confirm  --op-id ID --token T --ruleset-fp FP    only this op's token, before the deadline, unchanged ruleset
  abort    --op-id ID --token T [--reason R]       roll back now (OPNexus decided: tests failed)
  ack      --op-id ID --token T [--note N]         record that a person handled a conflict/failure
  expire   --op-id ID [--now] [--monitor]          dead-man entry points (A: timer+monitor, B: sleep+5)
  sweep                                            cron, every minute: third, independent trigger
  recover  --early | --start | --pkg-pre-remove | --pkg-post-install | --cleanup
  resolve  --op-id ID --token T --note N           a person resolved a conflict by hand: VERIFIED, not believed
  quarantine --op-id ID --note N                   move an UNREADABLE journal aside (only if the firewall verifies clean)
  status   [--op-id ID] | list | alerts | lockcheck --uuid UUID

States
  armed -> applying -> applied -> confirmed
                              \\-> rolled_back | rolled_back_merged | neutralized | conflict | rollback_failed -> failed
  armed --(deadline, never applied)--> expired_unapplied        arm problems: arm_failed      apply refusal: apply_failed
  0.1.46: a failed rollback never ends by itself (rollback_failed stays open and is retried with backoff and at every
  boot); "failed" means a person's verified resolution, or a restore that can never succeed (lost CARP password).
Every non-success end is an ALERT (ALERTS.jsonl in /conf/guardedchange, syslog user.crit tag "guardedchange").

Protection levels (0.1.49, spec "level", journalled): everything about the rollback is the same for both.
  full    (default) the change is proven in the configuration and in pf; OPNexus tests real connections before and
          after on the source interface (iface + test_ip) and confirms when they pass.
  basic   no source interface, no test client: the same effect proof, plus proof that OPNexus reaches the firewall over
          a NEW connection admitted by the changed system. arm refuses when this management connection cannot be seen
          in the state table (it could never be confirmed); confirm needs a fresh management probe under exactly the
          confirmed ruleset. Without a confirmation the firewall rolls back as always.

Conflict strategy: docs/KONFLIKTSTRATEGIE.md (field classes cosmetic/audit/policy, all-or-nothing restore).
Reboot inside the window: the early boot hook restores the last confirmed state in config.xml BEFORE rc.bootup
loads the first ruleset; the operation ends (rolled back), it is never re-applied automatically.
"""
import argparse
import fcntl
import hashlib
import shutil
import hmac
import json
import os
import re
import subprocess
import sys
import time

sys.dont_write_bytecode = True       # no __pycache__ next to the package files (pkg delete must leave nothing)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gc_common as C  # noqa: E402
import gc_types as T  # noqa: E402
import gc_hasync as HS  # noqa: E402
from gc_types import BudgetSpent, ConfigLockBusy, DiskFull, Refused, config_lock_free  # noqa: E402,F401 - re-exported (gc_api, tests)

ME = os.path.abspath(__file__)
SUCCESS = {"confirmed", "rolled_back", "rolled_back_merged", "expired_unapplied"}
ALERTING_FINAL = {"neutralized", "conflict", "failed", "apply_failed", "arm_failed"}
FINAL = SUCCESS | ALERTING_FINAL
OPEN = {"armed", "applying", "applied", "rollback_failed", "rollback_blocked"}
RESOLVABLE = {"conflict", "neutralized", "failed", "rollback_failed"}
OVERDUE_GRACE = 30           # seconds after the deadline: a still open operation is reported as overdue (alarm)
BLOCKED_RETRY = 5            # dead-man A retries a rollback blocked by a foreign config lock this often
MAX_ATTEMPTS = T.MAX_ATTEMPTS
RETRY_BACKOFF = (60, 120, 300, 900)     # after MAX_ATTEMPTS failures: wait this long, then every 15 minutes
FAILED_ALERT_EVERY = 3600               # ... and repeat the alarm at most this often
ABORT_RETRY_MIN = 60                    # an abort request of OPNexus may cut the backoff short, but not below this
MAX_EVENTS = 300                        # a journal that is retried for days must not grow without limit
ARCHIVE_AFTER_S = 30 * 86400            # ended journals move to ops/archive (M12)
PHP_TIMEOUT = T.PHP_TIMEOUT
LOCK_TIMEOUT = 20
PF_INFO_TIMEOUT = 10         # early hook: what pf shows before the rollback is only noted, never waited for long
# Worst case one holder keeps a journal lock: a rollback (find + undo + get = 3 x PHP_TIMEOUT, configctl filter reload
# 120 s, pf wait 30 s, state kill) or an apply write (PHP_TIMEOUT). A dead-man waits longer than that. A lock held
# beyond it means a LIVE holder (flock dies with its process): the waiter alerts and does NOT write without the lock
# (0.1.6, review F10; before: wrote lockless after 150 s, which could interleave with a slow rollback).
EXPIRE_LOCK_TIMEOUT = 3 * PHP_TIMEOUT + 210
MIN_REMAINING_AT_WRITE = 10  # re-checked under the journal lock immediately before the write (0.1.6, review F4)
MIN_WINDOW, MAX_WINDOW = 60, 1800
MIN_REMAINING_FOR_APPLY = 20
DEADMAN_START_LIMIT = 10     # seconds dead-man A may take from its start to "my timer loop is running"
GUARD_LOCK = os.path.join(C.JDIR, "guard.lock")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
LEVELS = ("full", "basic")
BASIC_PROBE_MAX_AGE_S = 120  # 0.1.49: the management probe a basic confirmation rests on is at most this old


def level_of(d):
    """Protection level of a spec or journal; journals written before 0.1.49 are full."""
    return d.get("level") or "full"


def config_openers():
    """Processes that have config.xml open (the holder of the lock is among them; FreeBSD cannot name it exactly)."""
    out = []
    for line in C.sh("/usr/bin/fstat", C.CONFIG_XML).stdout.splitlines()[1:]:
        p = line.split()
        if len(p) >= 3 and p[2] != str(os.getpid()):
            args = C.sh("/bin/ps", "-p", p[2], "-o", "etime=", "-o", "args=").stdout.strip()
            out.append({"user": p[0], "cmd": p[1], "pid": p[2], "etime_args": args[:160]})
    return out


def archive_dir():
    return os.path.join(C.OPS, "archive")


def jpath(op_id):
    p = os.path.join(C.OPS, f"{op_id}.json")
    if not os.path.exists(p):
        a = os.path.join(archive_dir(), f"{op_id}.json")
        if os.path.exists(a):
            return a
    return p


class Journal:
    def __init__(self, op_id, timeout=LOCK_TIMEOUT, lockless=False):
        self.path = jpath(op_id)
        self.lock = None
        # 0.1.46 (review H3): the rollback path must run on a full disk - there a write that fails is reported to
        # syslog and the work goes on (the next trigger reads the older state and repeats it; rollbacks are repeatable)
        self.best_effort = False
        self.unsaved = False
        if not lockless:
            self.lock = C.FileLock(self.path + ".lock", timeout=timeout).__enter__()
        with open(self.path) as f:
            self.d = json.load(f)

    def save(self):
        try:
            C.write_json_atomic(self.path, self.d)
            self.unsaved = False
        except OSError as e:
            if not self.best_effort:
                raise
            self.unsaved = True
            C.syslog("user.crit", C.log("journal.not_written", op_id=self.d.get("op_id"), state=self.d.get("state"),
                                        error=str(e)))

    def event(self, what, **kv):
        events = self.d.setdefault("events", [])
        events.append({"t": round(C.now(), 3), "event": what, **kv})
        if len(events) > MAX_EVENTS:
            del events[40:len(events) - MAX_EVENTS + 40]           # the beginning and the newest stay
        C.log("op.event", op_id=self.d.get("op_id"), event=what, **{k: v for k, v in kv.items() if k != "trace"})
        self.save()
        if what == "restore" and kv.get("validation_warnings"):        # 0.1.46 (review M10)
            C.alert(self.d.get("op_id"), "restore_saved_with_validation_errors", errors=kv["validation_warnings"][:5])

    def close(self):
        if self.lock is not None:
            self.lock.__exit__()
            self.lock = None


def jupdate(op_id, fn, timeout=LOCK_TIMEOUT):
    j = Journal(op_id, timeout=timeout)
    try:
        fn(j)
        j.save()
        return j.d
    finally:
        j.close()


def read(op_id):
    with open(jpath(op_id)) as f:
        return json.load(f)


def all_journals(include_archive=False):
    C.ensure_dirs()
    out = []
    if include_archive and os.path.isdir(archive_dir()):
        for f in sorted(os.listdir(archive_dir())):
            if f.endswith(".json"):
                try:
                    with open(os.path.join(archive_dir(), f)) as fh:
                        out.append(json.load(fh))
                except (OSError, ValueError) as e:
                    out.append({"op_id": f[:-5], "state": "unreadable", "unreadable": True, "error": str(e)[:200]})
    for f in sorted(os.listdir(C.OPS)):
        if f.endswith(".json"):
            try:
                with open(os.path.join(C.OPS, f)) as fh:
                    out.append(json.load(fh))
            except (OSError, ValueError) as e:
                # never FINAL: an unreadable journal keeps the runtime guard, blocks new operations and is alarmed
                # (0.1.6, review F10; before: mapped to "failed", which removed the guard and allowed a new arm).
                # 0.1.10 (review R6R-15): alarmed once per state of the file, not on every read (sweep, info, verify)
                path = os.path.join(C.OPS, f)
                try:
                    st = os.stat(path)
                    sig = f"{st.st_mtime_ns}:{st.st_size}"
                except OSError:
                    sig = "gone"
                mark = path[:-5] + ".unreadable-alerted"
                try:
                    with open(mark) as mf:
                        seen = mf.read().strip() == sig
                except OSError:
                    seen = False
                if not seen:
                    C.alert(f[:-5], "journal_unreadable", error=str(e))
                    try:
                        with open(mark, "w") as mf:
                            mf.write(sig)
                    except OSError:
                        pass
                out.append({"op_id": f[:-5], "state": "unreadable", "unreadable": True, "error": str(e)[:200]})
    return out


def open_ops():
    return [d for d in all_journals() if d.get("state") not in FINAL]


def clean_end(d):
    """The operation ended and nothing unconfirmed is configured any more: its HA sync target may run again."""
    return d.get("state") in SUCCESS | {"apply_failed", "arm_failed"} or \
        (d.get("state") in ALERTING_FINAL and bool((d.get("resolution") or {}).get("verified_at")))


def held_syncs():
    """0.1.46 (review M1): operations that ended cleanly but whose HA sync target is still emptied."""
    return [d for d in all_journals() if d.get("sync_hold_active") and clean_end(d)]


def release_sync(j, **kv):
    """Give the HA sync target back. Never raises; a failure is alarmed once and retried by the sweep."""
    if not j.d.get("sync_hold_active"):
        return True
    if C.budget_spent():                     # 0.1.48: early boot, no time left - the sweep does it, no false alarm
        return False
    op_id = j.d.get("op_id")
    target = (j.d.get("sync_hold") or {}).get("target")
    try:
        if any(d.get("op_id") != op_id and d.get("state") not in FINAL for d in all_journals()):
            ok, error = False, "another operation is open"
        else:
            ok, error = HS.release(j.d), None
    except Exception as e:  # noqa: BLE001 - config lock, full disk, PHP
        ok, error = False, f"{type(e).__name__}: {e}"
    if ok:
        j.d.pop("sync_alerted", None)
        j.event("sync_released", ok=True, note=j.d.get("sync_hold_note"), **kv)
    elif not j.d.get("sync_alerted"):
        j.d["sync_alerted"] = True
        j.event("sync_released", ok=False, error=error, **kv)
        C.alert(op_id, "ha_sync_target_not_restored", target=target, error=error)
    return ok


def retry_syncs():
    for d in held_syncs():
        try:
            j = Journal(d["op_id"])
            try:
                j.best_effort = True
                release_sync(j, by="sweep")
                j.save()
            finally:
                j.close()
        except Exception as e:  # noqa: BLE001
            C.log("sync.retry_error", op_id=d.get("op_id"), error=str(e))


def pending_verification():
    """Rolled back during boot (early hook) but pf not verified yet: the operation is not done (0.1.6, review F9)."""
    return [d for d in all_journals() if d.get("pf_verification_pending")]


def boot_finished():
    """rc.bootup has finished (no boot script running) and pf has a ruleset loaded."""
    if C.sh("/bin/pgrep", "-f", "rc.bootup").returncode == 0:
        return False
    return bool(C.sh("/sbin/pfctl", "-P", "-sr").stdout.strip())


# ------------------------------------------------------------------ runtime guard (independent of the package)

# the stop hooks: the work runs in a child that is polled for 15 s and then left behind - a shutdown is never held up
STOP_RUN_SH = (f"{C.PYTHON} \"$S\" </dev/null >/dev/null 2>&1 &\np=$!\nn=0\nwhile [ \"$n\" -lt 75 ]; do\n"
               "\tkill -0 \"$p\" 2>/dev/null || exit 0\n\tsleep 0.2\n\tn=$((n + 1))\ndone\n"
               "kill -9 \"$p\" 2>/dev/null\nexit 0\n")

# a full disk may leave no way to create the log file, and `cmd >> file` then does not run cmd at all
BOOT_LOG_SH = ("mkdir -p /var/log/guardedchange 2>/dev/null\nL=/var/log/guardedchange/boot.log\n"
               "( : >> \"$L\" ) 2>/dev/null || L=/dev/null\n")


def runtime_install():
    """Copy the scripts to /conf/guardedchange/runtime/<id>/ and write the cron entry + boot hooks that use THAT copy.
    Called under GUARD_LOCK at arm time, before the dead-men start."""
    files = sorted(f for f in os.listdir(C.HERE) if f.endswith((".py", ".php")))
    h = hashlib.sha256()
    for f in files:
        h.update(f.encode() + b"\0" + open(os.path.join(C.HERE, f), "rb").read())
    bid = f"{C.PLUGIN_VERSION}-{h.hexdigest()[:12]}"
    root = os.path.join(C.RT_ROOT, bid)
    if _bundle_digest(root, files) != h.hexdigest():        # 0.1.46 (review L3): an existing copy is checked, not trusted
        os.makedirs(C.RT_ROOT, mode=0o700, exist_ok=True)
        tmp = root + ".tmp"
        shutil.rmtree(tmp, ignore_errors=True)
        os.makedirs(tmp, mode=0o700)
        for f in files:
            with open(os.path.join(C.HERE, f), "rb") as src, open(os.path.join(tmp, f), "wb") as dst:
                dst.write(src.read())
                dst.flush()
                os.fsync(dst.fileno())
            os.chmod(os.path.join(tmp, f), 0o700)
        C._fsync_dir(os.path.join(tmp, "x"))
        shutil.rmtree(root, ignore_errors=True)
        os.replace(tmp, root)
        C._fsync_dir(root)
    guard = os.path.join(root, "gc_guard.py")
    hdr = "# Guarded Change runtime guard of an OPEN operation. Not a package file: removed by the guard when no operation\n" \
          "# is open any more. Keeps the operation guarded even if the package is removed or replaced.\n"
    _write_text(C.RT_CRON, hdr + "SHELL=/bin/sh\nPATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin\n"
                f"* * * * * root [ -f {guard} ] && {C.PYTHON} {guard} sweep >/dev/null 2>&1\n", 0o644)
    for path, mode in ((C.RT_EARLY, "--early"), (C.RT_START, "--start")):
        _write_text(path, "#!/bin/sh\n" + hdr + f"G={guard}\n[ -f \"$G\" ] || exit 0\n" + BOOT_LOG_SH +
                    f"{C.PYTHON} \"$G\" recover {mode} >> \"$L\" 2>&1\nexit 0\n", 0o755)
    stop = os.path.join(root, "gc_stop.py")
    _write_text(C.RT_STOP, "#!/bin/sh\n" + hdr + f"S={stop}\n[ -f \"$S\" ] || exit 0\n" + STOP_RUN_SH, 0o755)
    return {"bundle": root, "guard": guard, "cron": C.RT_CRON, "hooks": [C.RT_EARLY, C.RT_START, C.RT_STOP]}


def _bundle_digest(root, files):
    h = hashlib.sha256()
    try:
        for f in files:
            with open(os.path.join(root, f), "rb") as fh:
                h.update(f.encode() + b"\0" + fh.read())
    except OSError:
        return None
    return h.hexdigest()


def _write_text(path, text, mode):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def runtime_status():
    files = {"cron": os.path.exists(C.RT_CRON), "hook_early": os.access(C.RT_EARLY, os.X_OK),
             "hook_start": os.access(C.RT_START, os.X_OK), "hook_stop": os.access(C.RT_STOP, os.X_OK)}
    m = re.search(r"\] && \S+ (\S+) sweep", open(C.RT_CRON).read()) if files["cron"] else None
    files["guard"] = m.group(1) if m else None
    files["guard_present"] = bool(m) and os.path.exists(m.group(1))
    return files


def runtime_cleanup(locked=False):
    """Remove the runtime guard when no operation is open any more (under GUARD_LOCK, so a new arm cannot race it)."""
    def _do():
        if open_ops() or pending_verification():
            return False
        C.remove_ballast()                       # nothing is open: the reserved space is not needed
        if held_syncs():                         # 0.1.46 (M1): keep sweeping until the HA sync target is back
            return False
        for p in (C.RT_CRON, C.RT_EARLY, C.RT_START, C.RT_STOP):
            try:
                os.remove(p)
            except FileNotFoundError:
                pass
        shutil.rmtree(C.RT_ROOT, ignore_errors=True)
        C.log("runtime_guard.removed")
        return True
    if locked:
        return _do()
    try:
        with C.FileLock(GUARD_LOCK, timeout=5):
            return _do()
    except TimeoutError:
        return False


# ------------------------------------------------------------------ dead-men

def pidfile(op_id, tag):
    return os.path.join(C.RUNDIR, f"{op_id}.deadman-{tag}.pid")


def start_deadmen(op_id, deadline_ts, guard=ME):
    """Both dead-men run the RUNTIME copy of the guard (see runtime_install), not the package file."""
    a = C.sh("/usr/sbin/daemon", "-f", "-o", os.path.join(C.LOGDIR, f"{op_id}.deadman-a.log"), "-p", pidfile(op_id, "a"),
             C.PYTHON, guard, "expire", "--op-id", op_id, "--monitor", timeout=20)
    delay = max(1, int(deadline_ts - C.now()) + 5)
    b = C.sh("/usr/sbin/daemon", "-f", "-o", os.path.join(C.LOGDIR, f"{op_id}.deadman-b.log"), "-p", pidfile(op_id, "b"),
             "/bin/sh", "-c", f"sleep {delay}; exec {C.PYTHON} {guard} expire --op-id {op_id} --now", timeout=20)
    if a.returncode or b.returncode:
        raise RuntimeError(f"dead-man start failed: {a.stderr} {b.stderr}")


def deadman_status(op_id):
    out = {}
    for tag in ("a", "b"):
        info = {"alive": False, "pid": None}
        try:
            pid = int(open(pidfile(op_id, tag)).read().strip())
            info["pid"] = pid
            args = C.sh("/bin/ps", "-p", str(pid), "-o", "args=").stdout.strip()
            info["alive"] = op_id in args
            info["args"] = args[:160]
        except (OSError, ValueError):
            pass
        out[tag] = info
    return out


def readyfile(op_id):
    return os.path.join(C.RUNDIR, f"{op_id}.deadman-a.ready")


def _pid_of(op_id, tag):
    try:
        return int(open(pidfile(op_id, tag)).read().strip())
    except (OSError, ValueError):
        return None


def _process_gone(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except OSError:
        pass
    return False


def deadman_ready(op_id):
    """Wait until dead-man A says it runs its timer loop (scripts loaded, journal read) and both pid files are there
    (daemon(8) returns before it has written them). False: it did not. A pid file that is not there YET is not a dead
    process (0.1.47, review 2, N3): only a pid that was read and no longer exists ends the wait early."""
    until = time.monotonic() + DEADMAN_START_LIMIT
    while True:
        pids = [_pid_of(op_id, t) for t in ("a", "b")]
        if os.path.exists(readyfile(op_id)) and all(pids):
            return True
        if time.monotonic() > until or any(p and _process_gone(p) for p in pids):
            return os.path.exists(readyfile(op_id))            # readiness() judges the processes themselves
        time.sleep(0.05)


def stop_deadmen(op_id):
    try:
        os.remove(readyfile(op_id))
    except OSError:
        pass
    for tag in ("a", "b"):
        try:
            pid = int(open(pidfile(op_id, tag)).read().strip())
            if pid != os.getpid() and op_id in C.sh("/bin/ps", "-p", str(pid), "-o", "args=").stdout:
                os.kill(pid, 15)
        except (OSError, ValueError):
            pass


def readiness(op_id):
    """Proof that the rollback will happen without OPNexus: both dead-men alive, sweeper and boot hooks installed."""
    st = C.guard_readiness_static()
    dm = deadman_status(op_id)
    rt = runtime_status()
    problems = list(st["problems"]) + [f"dead-man {t} not running" for t, v in dm.items() if not v["alive"]]
    problems += [f"runtime guard: {k} missing" for k in ("cron", "hook_early", "hook_start", "guard_present") if not rt[k]]
    if C.ballast_size() != C.BALLAST_BYTES:
        problems.append("the disk reserve of the rollback (ballast) could not be created")
    if not C.tmp_reserve_ok():
        problems.append(f"the reserve of the rollback in {C.TMPDIR} could not be created")
    return {"ready": not problems, "problems": problems, "deadmen": dm, "runtime_guard": rt,
            **{k: v for k, v in st.items() if k != "problems"}}


# ------------------------------------------------------------------ arm / apply / confirm / abort / ack

def validate_spec(spec):
    if not C.OP_ID_RE.match(spec.get("op_id", "")):
        raise Refused("bad_request", "op_id must be a lowercase UUID")
    if not re.match(r"^[0-9a-f]{64}$", spec.get("token_sha256", "")):
        raise Refused("bad_request", "token_sha256 must be 64 hex characters")
    w = int(spec.get("window_s", 0))
    if not MIN_WINDOW <= w <= MAX_WINDOW:
        raise Refused("bad_request", f"window_s must be {MIN_WINDOW}..{MAX_WINDOW}")
    ch = spec.get("change")
    if not isinstance(ch, dict) or not ch:
        raise Refused("bad_request", "change missing")
    T.of(ch).validate(ch)                     # 0.1.13: the change type checks the shape of its change
    if spec.get("management_path") not in (None, "ack"):     # 0.1.23 (Beta 2.4)
        raise Refused("bad_request", "management_path must be 'ack' or absent")
    inst = spec.get("installation")
    if inst is not None:                      # 0.1.17 (Beta 1.5): which OPNexus installation holds the operation
        if not isinstance(inst, dict) or not re.match(r"^[A-Za-z0-9._:-]{1,64}$", str(inst.get("id") or "")) or \
                len(str(inst.get("label") or "")) > 80:
            raise Refused("bad_request", "installation must be {id: [A-Za-z0-9._:-]{1,64}, label: <=80 chars}")
    if level_of(spec) not in LEVELS:
        raise Refused("bad_request", "level must be 'full' or 'basic'")
    if not re.match(r"^[0-9a-f]{64}$", spec.get("coverage_fingerprint", "")):
        raise Refused("bad_request", "coverage_fingerprint (from the preflight) is required")
    if level_of(spec) == "full" and (not spec.get("iface") or not spec.get("test_ip")):
        raise Refused("bad_request", "iface and test_ip are required for level 'full'")


def preflight_now(d):
    import gc_preflight
    if level_of(d) == "basic":
        return gc_preflight.run_basic()
    return gc_preflight.run(d["iface"], d["test_ip"], "inet")


def check_management_visible(peer):
    """0.1.49, level basic, BEFORE anything is changed: the connection this arm request arrived on must be visible in
    the state table. A basic change is confirmed only after such a proof; where it can never be given (pf skips the
    interface, a tunnel or proxy on the firewall itself, no API request at all) the change would only be rolled back.
    `peer` is set by the API controller from the web server's view, never by the caller."""
    import gc_mgmtprobe
    peer = peer if isinstance(peer, dict) else {}
    try:
        res = gc_mgmtprobe.probe(str(peer.get("addr") or ""), int(peer.get("port") or 0),
                                 int(peer.get("server_port") or 0))
    except (TypeError, ValueError):
        res = {"ok": False, "why": "peer address/port of this request unknown"}
    if not res.get("ok"):
        raise Refused("management_unprovable", "the firewall does not see this management connection in its state table "
                      f"({res.get('why')}); a change with basic protection could never be confirmed - nothing was changed")
    return res["peer"]


def check_support(type_name):
    """Version / kernel / guard files / firmware action: asked at arm AND again at apply (0.1.46)."""
    if C.firmware_busy():
        raise Refused("firmware_busy", "OPNsense is installing or updating packages; try again when it is done - "
                      "nothing was changed")
    cap = C.capability()
    if not cap["supported"]:
        raise Refused("unsupported_firewall", "; ".join(cap["reasons"]))
    if cap.get("support") == "selftest" and type_name not in C.SELFTEST_TYPES:     # 0.1.46 (review M9)
        raise Refused("unsupported_firewall", f"on a version admitted by the self-test only "
                      f"{', '.join(C.SELFTEST_TYPES)} changes are possible, not {type_name!r}")
    return cap


def cmd_arm(spec):
    validate_spec(spec)
    op_id = spec["op_id"]
    C.ensure_dirs()
    with C.FileLock(GUARD_LOCK, timeout=LOCK_TIMEOUT):
        if os.path.exists(jpath(op_id)):                       # idempotent: a repeated request never arms twice
            d = read(op_id)
            if d.get("token_sha256") != spec["token_sha256"]:
                raise Refused("op_id_conflict", "this op_id exists with another token")
            return status_view(d, note="already_armed")
        retry_syncs()
        others = open_ops()
        if others:
            raise Refused("operation_open", "another Guarded Change operation is open on this firewall",
                          open=[o["op_id"] for o in others])
        unverified = pending_verification()           # 0.1.46 (review L1): a boot rollback is not done until verified
        if unverified:
            raise Refused("operation_open", "the rollback of the last operation is not verified yet (after a reboot); "
                          "try again in a minute", open=[o["op_id"] for o in unverified])
        if held_syncs():
            raise Refused("ha_sync_unknown", "the HA sync target held by an earlier operation could not be put back yet")
        disk = C.disk_status()["problems"]            # 0.1.46 (review H3)
        if disk:
            raise Refused("guard_not_ready", "; ".join(disk) + " - free disk space on the firewall first; nothing was "
                          "changed", problems=disk)
        cap = check_support(T.of(spec["change"]).name)
        pre = preflight_now(spec)
        if not pre["supported"]:
            raise Refused("coverage_not_confirmed", "preflight refuses this configuration",
                          blockers=pre["blockers"])
        if pre["coverage_fingerprint"] != spec["coverage_fingerprint"]:
            raise Refused("preflight_stale", "coverage-relevant configuration changed since the preflight")
        level = level_of(spec)
        peer = check_management_visible(spec.get("request_peer")) if level == "basic" else None
        ch = spec["change"]
        typ = T.of(ch)
        d = {"op_id": op_id, "token_sha256": spec["token_sha256"], "change": ch, "marker": f"[gc:{op_id[:8]}]",
             "type": typ.name, "type_version": typ.version, "level": level,
             # level basic has no tested source interface and no test client, whatever the request says
             "iface": spec["iface"] if level == "full" else None, "test_ip": spec["test_ip"] if level == "full" else None,
             "management_peer": peer, "coverage_fingerprint": pre["coverage_fingerprint"],
             "created": C.now(), "window_s": int(spec["window_s"]), "deadline_ts": C.now() + int(spec["window_s"]),
             "state": "armed", "attempts": 0, "plugin_version": C.PLUGIN_VERSION, "opnsense_version": cap["opnsense_version"],
             "lab_faults_active": C.lab_faults(), "requested_by": spec.get("requested_by", "")[:120],
             "installation": {"id": str((spec.get("installation") or {}).get("id") or ""),
                              "label": str((spec.get("installation") or {}).get("label") or "")[:80]}
             if spec.get("installation") else None,
             "management_path_ack": spec.get("management_path") == "ack"}
        # 0.1.44 (review B6R-07): never activate somebody else's saved-but-unapplied changes with ours
        pending = T.pending_unapplied()
        if pending:
            raise Refused("pending_changes", "changes saved on the firewall but not applied yet would be activated with "
                          "this one: " + "; ".join(pending) + " - apply or revert them in OPNsense first", problems=pending)
        # 0.1.13: current state, scope and provable effect are the change type's decision - BEFORE anything is applied
        d.update(typ.arm(d, ch, d["iface"]))
        # 0.1.30 (B5.5): an HA config sync target is held (emptied) for the window - for every change type
        try:
            d["sync_hold"] = HS.plan()
        except Exception as e:  # noqa: BLE001 - not knowing the sync target means not knowing where a change may go
            raise Refused("ha_sync_unknown", f"the HA sync settings cannot be read: {type(e).__name__}: {e}") from e
        C.write_json_atomic(jpath(op_id), d)
        jupdate(op_id, lambda j: j.event("armed", deadline_ts=d["deadline_ts"], window_s=d["window_s"]))
        try:
            C.ensure_ballast()                    # 0.1.46 (review H3): checked by readiness()
            rt = runtime_install()
            jupdate(op_id, lambda j: (j.d.__setitem__("runtime_guard", rt), j.event("runtime_guard_installed", **rt)))
            start_deadmen(op_id, d["deadline_ts"], guard=rt["guard"])
            started = deadman_ready(op_id)           # 0.1.46: proof instead of a fixed pause of 1 s
            ready = readiness(op_id)
            if not started:
                ready = dict(ready, ready=False, problems=ready["problems"] + ["dead-man a did not reach its timer loop"])
        except Exception as e:  # noqa: BLE001
            ready = {"ready": False, "problems": [f"{type(e).__name__}: {e}"]}

        def mark(j):
            j.d["readiness"] = ready
            if not ready["ready"]:
                j.d["state"] = "arm_failed"
            j.event("readiness", **ready)
        jupdate(op_id, mark)
        if not ready["ready"]:
            stop_deadmen(op_id)
            runtime_cleanup(locked=True)
            C.alert(op_id, "arm_failed_guard_not_ready", problems=ready["problems"])
            raise Refused("guard_not_ready", "rollback guard not ready; nothing was changed", problems=ready["problems"])
        return status_view(read(op_id))


def cmd_apply(op_id, token):
    d = read(op_id)
    check_token(d, token)                 # 0.1.6 (review F14): apply needs the operation's token like confirm/abort
    if d["state"] in ("applying", "applied") or d["state"] in FINAL:
        return status_view(d, note="already_" + d["state"])  # idempotent: never a second write
    if d["state"] != "armed":
        raise Refused("bad_state", f"state {d['state']}")
    if d["deadline_ts"] - C.now() < MIN_REMAINING_FOR_APPLY:
        raise Refused("window_too_short", "less than 20 s of the window left; nothing applied")
    ready = readiness(op_id)
    if not ready["ready"]:
        raise Refused("guard_not_ready", "rollback guard no longer ready; nothing applied", problems=ready["problems"])
    typ = T.of(d)
    check_support(typ.name)                   # 0.1.46: an update between arm and apply is noticed
    pre = preflight_now(d)
    if not pre["supported"] or pre["coverage_fingerprint"] != d["coverage_fingerprint"]:
        jupdate(op_id, lambda j: j.event("apply_refused_preflight", supported=pre["supported"],
                                         blockers=[b["code"] for b in pre["blockers"]]))
        raise Refused("preflight_stale", "coverage changed between arming and applying; nothing applied",
                      blockers=pre["blockers"])
    f = C.lab_faults()
    if f.get("hang_apply_s"):
        time.sleep(int(f["hang_apply_s"]))                      # LAB: begin hangs before the write
    # 0.1.6 (review F4): the journal lock is HELD across the write. A dead-man that fires meanwhile waits for it and
    # then sees either "armed" (nothing written) or "applied" with the object id and post state - never a write in flight.
    j = Journal(op_id, timeout=LOCK_TIMEOUT)
    try:
        if j.d["state"] in FINAL:                            # a dead-man ended it while the begin hung
            C.alert(op_id, "apply_aborted_window_already_over", note="change NOT applied", state=j.d["state"])
            raise Refused("window_over", "the window ended before the change was written; nothing applied")
        if j.d["state"] != "armed":
            return status_view(j.d, note="already_" + j.d["state"])
        left = j.d["deadline_ts"] - C.now()
        if left < MIN_REMAINING_AT_WRITE:
            j.d["state"], j.d["finished_at"] = "expired_unapplied", C.now()
            j.event("apply_aborted_window_too_short_at_write", seconds_left=round(left, 1))
            C.alert(op_id, "apply_aborted_window_already_over", note="change NOT applied")
            stop_deadmen(op_id)
            raise Refused("window_over", "the window ended before the change was written; nothing applied")
        j.d["state"] = "applying"
        j.d["apply_pid"] = os.getpid()
        j.d.update(typ.before_write(j.d))
        j.event("applying", readiness_ok=True, preflight_fp=pre["coverage_fingerprint"], seconds_left=round(left, 1))
        if f.get("slow_write_s"):
            time.sleep(int(f["slow_write_s"]))                  # LAB: the write itself is slow (deadline passes)
        disk = C.disk_status()["problems"]                      # 0.1.46 (review H3): again, right before the write
        if disk:
            j.d["state"], j.d["finished_at"] = "apply_failed", C.now()
            j.event("apply_failed", detail={"status": "disk_full", "problems": disk, "verified_unchanged": True})
            stop_deadmen(op_id)
            C.alert(op_id, "apply_failed", detail="; ".join(disk))
            raise Refused("guard_not_ready", "; ".join(disk) + " - nothing was applied", problems=disk)
        try:
            held = HS.hold(j.d, j.save)                         # 0.1.30: nothing unconfirmed may reach the HA peer
        except Exception as e:  # noqa: BLE001 - nothing of the change is written yet
            j.d["state"], j.d["finished_at"] = "apply_failed", C.now()
            release_sync(j)
            j.event("apply_failed", detail={"status": "ha_sync_hold_failed", "error": f"{type(e).__name__}: {e}",
                                            "verified_unchanged": True})
            stop_deadmen(op_id)
            C.alert(op_id, "apply_failed", detail="the HA sync target could not be held; nothing was applied")
            raise Refused("ha_sync_unknown", "the HA sync target could not be held; nothing was applied") from e
        if not held:
            j.d["state"], j.d["finished_at"] = "apply_failed", C.now()
            j.event("apply_failed", detail={"status": "ha_sync_changed", "verified_unchanged": True})
            stop_deadmen(op_id)
            raise Refused("ha_sync_changed", "the HA sync target changed since arming; nothing was applied")
        if (j.d.get("sync_hold") or {}).get("held"):
            j.event("sync_held", target=j.d["sync_hold"]["target"])
        try:
            # 0.1.26 (B5.3): a change set writes several parts and records each in the journal between them
            r = typ.write_j(j) if hasattr(typ, "write_j") else typ.write(j.d)
        except ConfigLockBusy as e:
            # the PHP process waited for a foreign config lock and was stopped: verify nothing was written
            if typ.written(j.d) or not typ.untouched(j.d):   # 0.1.46 (review H6): the running system counts, too
                j.event("apply_interrupted_unknown", error=str(e))
                raise
            j.d["state"], j.d["finished_at"] = "apply_failed", C.now()
            release_sync(j)
            j.event("apply_failed", detail={"status": "config_locked", "error": str(e), "verified_unchanged": True})
            stop_deadmen(op_id)
            C.alert(op_id, "apply_failed", detail="configuration lock held by another process; nothing written")
            raise Refused("config_locked", "the configuration lock is held by another process; nothing was applied")
        if r.get("status") != "ok":
            j.d["state"], j.d["finished_at"] = "apply_failed", C.now()
            release_sync(j)
            j.event("apply_failed", detail=r.get("raw", r))
            stop_deadmen(op_id)
            C.alert(op_id, "apply_failed", detail=r.get("raw", r))
            if r.get("status") == "changed_since_arm":
                raise Refused("changed_since_arm", "the object was changed by somebody else after arming; nothing applied",
                              fields=r.get("fields"))
            raise Refused("apply_failed", "OPNsense refused the change", detail_obj=r.get("raw", r))
        if f.get("exit_after_apply"):
            os._exit(137)                                       # LAB: crash between write and journal
        j.d.update(r["journal"], state="applied", applied_at=C.now())
        j.event("applied", **{"uuid": r.get("object_id")}, seconds_left=round(j.d["deadline_ts"] - C.now(), 1))
    finally:
        j.close()
        if read(op_id).get("state") in FINAL:
            runtime_cleanup()
    late = C.now() >= d["deadline_ts"]
    aw = typ.after_write(read(op_id), r)
    fp = C.ruleset_fingerprint()
    tables = _tables()

    loaded_at = C.now()

    def mark(j):
        j.d["loaded_at"] = loaded_at           # 0.1.49: the running system holds the change from here on
        j.d["applied_ruleset_fp"] = fp
        j.d["applied_tables"] = tables
        j.d.update(aw["journal"])
        j.event("pf_reloaded", **aw["event"], after_deadline=late)
    jupdate(op_id, mark)
    if aw.get("alert"):
        C.alert(op_id, aw["alert"][0], **aw["alert"][1])
    if late:
        # the write finished after the deadline (slow PHP): the state is "applied" with object id and post, so the
        # dead-men roll it back normally; tell the caller instead of reporting success
        raise Refused("window_over", "the window ended while the change was written; the guard rolls it back")
    typ.lab_after_reload(read(op_id), f)
    proof = typ.effect_proof(read(op_id))
    jupdate(op_id, lambda j: (j.d.__setitem__("effect_proof", proof), j.event(
        "effect_proof", ok=proof["ok"], saved_ok=proof["saved"]["ok"], active_ok=proof["active"].get("ok"),
        reason=proof.get("reason"))))
    if not proof["ok"]:
        # 0.1.7: no unproven change stays: roll back NOW (locally, verified), independent of OPNexus
        C.alert(op_id, "effect_not_proven", reason=proof.get("reason"), saved=proof["saved"], active=proof["active"])
        do_expire(op_id, "effect proof failed after apply", aborted=True, reason="effect_not_proven")
        after = read(op_id)
        raise Refused("effect_not_proven", f"the change is not proven effective ({proof.get('reason')}); "
                                           f"rolled back: {after.get('state')}", proof=proof, state=after.get("state"))
    return status_view(read(op_id))


def _tables():
    """Per-table digests, only to name what changed when the fingerprint differs."""
    try:
        return C.table_digests()
    except Exception:  # noqa: BLE001
        return None


def check_token(d, token):
    if not TOKEN_RE.match(token or "") or not hmac.compare_digest(hashlib.sha256(token.encode()).hexdigest(), d["token_sha256"]):
        raise Refused("token_mismatch", "token does not belong to this operation")


def cmd_mgmtprobe(op_id, peer, pport, lport):
    """0.1.23 (Beta 2.4): see gc_mgmtprobe. Recorded in the journal of an applied operation (the latest result; a
    management-path operation needs created_after_apply at confirm)."""
    import gc_mgmtprobe
    try:
        pport, lport = int(pport), int(lport)
    except (TypeError, ValueError):
        raise Refused("bad_request", "peer_port/server_port must be numbers") from None
    if op_id is None:
        return {"probe": gc_mgmtprobe.probe(peer, pport, lport)}
    out = {}

    def rec(j):
        applied = j.d.get("state") == "applied"
        basic = level_of(j.d) == "basic"
        # 0.1.49: "after the change" means after it was LOADED - a connection opened between the write and the end of the
        # reload was admitted by the old rules. Basic protection rests on this proof, so there is no fallback for it.
        since = (j.d.get("loaded_at") or (None if basic else j.d.get("applied_at"))) if applied else None
        fp = C.ruleset_fingerprint() if basic and applied else None
        res = gc_mgmtprobe.probe(peer, pport, lport, since)
        if fp:
            res["ruleset_fp"] = fp
        if applied:
            j.d["management_probe"] = res
        j.event("management_probe", ok=res.get("ok"), created_after_apply=res.get("created_after_apply"),
                peer=res.get("peer"), age_s=(res.get("state") or {}).get("age_s"), since_apply_s=res.get("since_apply_s"))
        out["probe"] = res
    jupdate(op_id, rec)
    return {"probe": out["probe"], "management_path": read(op_id).get("management_path")}


def basic_unproven(d, ruleset_fp):
    """0.1.49: None, or why the management probe of a basic operation does not carry a confirmation of this ruleset."""
    mp = d.get("management_probe") or {}
    if mp.get("created_after_apply") is not True:
        return "no probe on a connection created after the change was loaded"
    if not ruleset_fp or mp.get("ruleset_fp") != ruleset_fp:
        return "the probe was taken under another ruleset than the one to be confirmed"
    if C.now() - (mp.get("t") or 0) > BASIC_PROBE_MAX_AGE_S:
        return f"the probe is older than {BASIC_PROBE_MAX_AGE_S} s"
    return None


def cmd_confirm(op_id, token, ruleset_fp):
    if not os.path.exists(jpath(op_id)):
        raise Refused("unknown_operation", "no such operation on this firewall")
    j = Journal(op_id)
    try:
        st = j.d["state"]
        try:
            check_token(j.d, token)
        except Refused:
            j.event("confirm_refused", reason="token mismatch")
            raise
        if st == "confirmed":
            if j.d.get("sync_hold_active"):                  # 0.1.46 (review M1): a second confirm finishes the job
                release_sync(j)
                j.save()
            return status_view(j.d, note="already_confirmed")
        if st != "applied":
            j.event("confirm_refused", reason=f"state={st}")
            raise Refused("bad_state", f"state {st}: only an applied, unconfirmed change can be confirmed")
        if C.now() > j.d["deadline_ts"]:
            j.event("confirm_refused", reason="deadline passed")
            raise Refused("deadline_passed", "the confirmation window is over")
        typ = T.of(j.d)
        if typ.changed_since_apply(j.d, typ.current(j.d)):
            j.event("confirm_refused", reason="object changed since apply")
            raise Refused("object_changed", "the object was changed by somebody else after Guarded Change applied it")
        mp = j.d.get("management_path")
        if mp and not ((j.d.get("management_probe") or {}).get("created_after_apply") is True):
            # 0.1.23 (Beta 2.4): a change of the management path is confirmed only by an OPNexus that came back on a
            # connection created after the change (an old connection could survive a change that blocks new ones)
            j.event("confirm_refused", reason="management path not proven on a new connection")
            raise Refused("management_path_unproven", "the management path was not proven on a connection created "
                          "after the change (management probe missing or failed)")
        if level_of(j.d) == "basic":
            why = basic_unproven(j.d, ruleset_fp)
            if why:
                j.event("confirm_refused", reason=f"basic: {why}")
                raise Refused("management_path_unproven", f"the management access is not proven: {why} - run the "
                              "management probe on a new connection and confirm again")
        if not (j.d.get("effect_proof") or {}).get("ok"):          # 0.1.7: never confirm an unproven change
            j.event("confirm_refused", reason="effect not proven")
            raise Refused("effect_not_proven", "the effect of the change was not proven in the active ruleset")
        again = typ.effect_proof(j.d)
        if not again["ok"]:
            j.event("confirm_refused", reason="effect proof no longer holds", detail=again.get("reason"))
            raise Refused("effect_not_proven", f"the effect proof no longer holds at confirm: {again.get('reason')}")
        j.d["effect_proof_at_confirm"] = again
        now_fp = C.ruleset_fingerprint()
        if now_fp != ruleset_fp:
            before, after = j.d.get("applied_tables"), _tables()
            changed = None if before is None or after is None else \
                sorted(t for t in set(before) | set(after) if before.get(t) != after.get(t))
            j.event("confirm_refused", reason="ruleset changed since the post-tests", expected=ruleset_fp, now=now_fp,
                    tables_changed=changed)
            raise Refused("ruleset_changed", "the loaded ruleset changed after the post-tests; test again")
        if C.now() > j.d["deadline_ts"]:                           # 0.1.10 (review R6R-13): the checks above take time
            j.event("confirm_refused", reason="deadline passed during the confirm checks")
            raise Refused("deadline_passed", "the confirmation window ended during the confirm checks")
        j.d["state"] = "confirmed"
        j.d["confirmed_at"] = C.now()
        j.event("confirmed", ruleset_fp=now_fp)
        release_sync(j)                              # 0.1.30: the confirmed change may be synchronised again
        j.save()
        if hasattr(typ, "after_confirm"):        # 0.1.29 (B5.5): e.g. the HA sync target held for the window comes back
            try:
                typ.after_confirm(j.d)
                j.event("after_confirm", ok=True)
            except Exception as e:  # noqa: BLE001 - the change stays confirmed; the leftover is reported
                j.event("after_confirm", ok=False, error=f"{type(e).__name__}: {e}")
                C.alert(op_id, "after_confirm_failed", error=f"{type(e).__name__}: {e}")
        stop_deadmen(op_id)
        view = status_view(j.d)
    finally:
        j.close()
    runtime_cleanup()
    return view


def cmd_abort(op_id, token, reason):
    if not os.path.exists(jpath(op_id)):
        raise Refused("unknown_operation", "no such operation on this firewall")
    d = read(op_id)
    check_token(d, token)
    if d["state"] in FINAL:
        return status_view(d, note="already_" + d["state"])
    do_expire(op_id, f"abort requested: {reason[:200]}", aborted=True)
    return status_view(read(op_id))


def cmd_verify(op_id=None):
    """0.1.7, READ-ONLY (no reload, no state change): is the protection state of this firewall - or of one operation -
    proven safe right now? OPNexus uses it to clear a late blocking alarm. With an operation: its journal is readable
    and final (boot verification done), no UNCONFIRMED Guarded Change value is active in the configuration (a confirmed
    change is the intended state), and the running system agrees with the configuration for that object (the change
    type checks). Firewall-wide: no open operation, no unreadable journal, no pending boot verification, and every
    change type finds no leftovers of its operations."""
    js = all_journals(include_archive=op_id is None)      # confirmed journals explain the markers in the configuration
    out = {"checked_at": round(C.now(), 3), "alerts_last_seq": max(C._last_seq(), C._max_seq_in_files()),
           "alerts_stream": C.current_stream(), "plugin_version": C.PLUGIN_VERSION,
           "open_operations": [d["op_id"] for d in js if d.get("state") not in FINAL and not d.get("unreadable")],
           "unreadable_journals": [d["op_id"] for d in js if d.get("unreadable")],
           "pending_verification": [d["op_id"] for d in js if d.get("pf_verification_pending")]}
    problems = []
    if out["unreadable_journals"]:
        problems.append("unreadable journal(s)")
    if op_id is None:
        if out["open_operations"]:
            problems.append("open operation(s)")
        if out["pending_verification"]:
            problems.append("boot verification pending")
        by_type = {}
        for d in js:
            if not d.get("unreadable"):
                by_type.setdefault(T.type_name(d), []).append(d)
                if T.type_name(d) == "changeset":           # 0.1.26 (B5.3): every part is checked by its own type
                    import gc_type_changeset
                    for name, v in gc_type_changeset.part_views(d):
                        by_type.setdefault(name, []).append(v)
        details = {"marker_rules_unconfirmed": [], "operations_not_clean": []}
        for name, typ in T.load().items():
            res = typ.firewall_check(by_type.get(name, []), ALERTING_FINAL)
            problems += res.pop("problems", [])
            for k, v in res.items():
                details.setdefault(k, [])
                details[k] += v
        held = [d["op_id"] for d in js if not d.get("unreadable") and d.get("state") in FINAL and d.get("sync_hold_active")]
        if held:                                         # 0.1.30: an HA sync target emptied for a window was not put back
            waiting = [d["op_id"] for d in js if d["op_id"] in held and not clean_end(d)]
            problems.append("HA sync held until the operation(s) are resolved" if set(waiting) == set(held)
                            else "HA sync target held by ended operation(s) not restored")
            details.setdefault("sync_not_restored", []).extend(held)
        unknown = sorted(set(by_type) - set(T.TYPES))
        if unknown:                                      # journals of a type this plugin cannot check: not verified
            problems.append(f"operation(s) of unsupported change type(s) {unknown}")
        out.update(scope="firewall", verified=not problems, problems=problems, **details)
        return out
    if not os.path.exists(jpath(op_id)):
        out.update(scope="operation", op_id=op_id, known=False, verified=False,
                   problems=problems + ["the firewall does not know this operation"])
        return out
    d = read(op_id)
    more, fields = T.of(d).operation_check(d, FINAL)
    problems += more
    out.update(fields)
    out.update(scope="operation", op_id=op_id, known=True, state=d.get("state"), verified=not problems, problems=problems)
    return out


def cmd_resolve(op_id, token, note):
    """A person says the conflict/failure was resolved by hand. Verified, not believed (the change type checks that
    Guarded Change's unconfirmed values are gone and the running system agrees). Only then is the resolution recorded."""
    d = read(op_id)
    check_token(d, token)
    if d["state"] not in RESOLVABLE:
        raise Refused("bad_state", f"state {d['state']}: only conflict / neutralized / failed operations are resolved by hand")
    res = T.of(d).resolve_check(d)
    if not res["verified"]:
        jupdate(op_id, lambda j: j.event("manual_resolution_refused", reason=res["refused_event"], note=note[:300]))
        out = {"verified": False, "reason": res["reason"], "operation": status_view(read(op_id))}
        if "comparison" in res:
            out["comparison"] = res["comparison"]
        return out

    def mark(j):
        j.d["resolution"] = {"verified_at": C.now(), "note": note[:500], **res["resolution"]}
        if j.d["state"] == "rollback_failed":        # 0.1.46 (review H5): a person ends the retries, verified
            j.d["state"], j.d["finished_at"] = "failed", C.now()
            j.d.pop("next_retry_ts", None)
        j.event("manual_resolution_verified", note=note[:300], **res["event"])
        release_sync(j, after="resolution")          # 0.1.37: the verified state may be synchronised again
    jupdate(op_id, mark)
    if d["state"] == "rollback_failed":
        stop_deadmen(op_id)
        runtime_cleanup()
    return {"verified": True, "operation": status_view(read(op_id))}


def cmd_ack(op_id, token, note):
    d = read(op_id)
    check_token(d, token)

    def mark(j):
        j.d.setdefault("acks", []).append({"t": C.now(), "note": note[:500]})
        j.event("acknowledged", note=note[:500])
    jupdate(op_id, mark)
    return status_view(read(op_id))


# ------------------------------------------------------------------ rollback

def rollback(j, reason, boot=False):
    d = j.d
    typ = T.of(d)
    T.check_budget()                                   # 0.1.48: early boot hook only
    T.check_room()                                     # 0.1.46 (review H3): never save config.xml on a full disk
    if not config_lock_free():
        raise ConfigLockBusy("configuration lock held by another process before the rollback started")
    if d.get("state") == "applying" and not boot and typ.write_in_flight():
        # 0.1.6 (review F4): an apply write of this operation is still running (e.g. an orphaned PHP process after the
        # apply process died): deciding "absent" now could miss the object it is about to write -> wait, like a lock
        raise ConfigLockBusy("an apply write is still running")
    d["attempts"] = d.get("attempts", 0) + 1
    d["last_attempt_ts"] = round(C.now(), 3)
    j.event("rollback_attempt", n=d["attempts"], reason=reason, boot=boot)
    f = C.lab_faults()
    if f.get("restore_exception") and (f["restore_exception"] == "always" or d["attempts"] == 1):
        raise RuntimeError("LAB FAULT restore_exception")
    typ.rollback(j, boot=boot)


def retry_due(d, boot=False, aborted=False, reason=None):
    """0.1.46 (review H5): the first MAX_ATTEMPTS failures are retried by every trigger, later ones after a backoff -
    but always at boot and on a package change."""
    if d.get("attempts", 0) < MAX_ATTEMPTS or boot or reason == "package":
        return True
    if aborted and C.now() - d.get("last_attempt_ts", 0) >= ABORT_RETRY_MIN:
        return True
    return C.now() >= d.get("next_retry_ts", 0)


def note_failure(j):
    """A rollback attempt failed: alarm and schedule the next one. It never gives up by itself."""
    d = j.d
    n = d.get("attempts", 0)
    info = dict(d.get("rollback_failure") or {"code": "ROLLBACK_EXCEPTION"})
    code = info.pop("code", "ROLLBACK_EXCEPTION")
    if n >= MAX_ATTEMPTS:
        d["next_retry_ts"] = round(C.now() + RETRY_BACKOFF[min(n - MAX_ATTEMPTS, len(RETRY_BACKOFF) - 1)], 3)
    j.event("rollback_will_be_retried", attempts=n, next_retry_ts=d.get("next_retry_ts"))
    if n <= MAX_ATTEMPTS or C.now() - d.get("failure_alerted_ts", 0) >= FAILED_ALERT_EVERY:
        d["failure_alerted_ts"] = C.now()
        C.alert(d["op_id"], code, state=d["state"], attempts=n, next_retry_ts=d.get("next_retry_ts"), **info)


def do_expire(op_id, why, boot=False, aborted=False, reason=None, note=None):
    """End an operation that is not confirmed. Returns the state reached (None: the journal was not available).
    `note` = (event, details) of the caller: journalled here, AFTER the reserved space was given back (0.1.47, N1)."""
    left = C.budget_left()                        # 0.1.48: in the early boot hook nobody holds a journal for long
    wait = EXPIRE_LOCK_TIMEOUT if left is None else min(EXPIRE_LOCK_TIMEOUT, max(LOCK_TIMEOUT, left))
    try:
        j = Journal(op_id, timeout=wait)
    except TimeoutError:
        # a live process holds the journal longer than any rollback or apply can take: alarm, do not write without
        # the lock (0.1.6, review F10). The next dead-man / sweep tries again; the overdue alarm stays visible.
        C.alert(op_id, "journal_lock_timeout_not_written", by=why, waited_s=round(wait))
        return None
    j.best_effort = True                          # 0.1.46 (review H3): a full disk must not stop the rollback
    try:
        _expire_locked(j, op_id, why, boot, aborted, reason, note)
    finally:
        state = j.d.get("state")
        final = state in FINAL and not j.unsaved  # unsaved: the disk still says open - the dead-men stay
        if final:
            stop_deadmen(op_id)
        j.close()
    if final:
        runtime_cleanup()
    elif state in OPEN and state != "armed":
        C.ensure_ballast()                        # for the next attempt, as soon as there is room again
    return state


def _must_wait(d, boot):
    """The rollback cannot write now anyway (foreign configuration lock, our own apply write still running): the
    reserved space stays reserved for the moment it can (0.1.47, review 2, N6). In doubt: False."""
    try:
        return not config_lock_free() or (d.get("state") == "applying" and not boot and T.of(d).write_in_flight())
    except Exception:  # noqa: BLE001
        return False


def _expire_locked(j, op_id, why, boot, aborted, reason, note=None):
    st = j.d["state"]
    if st in FINAL:
        return
    if st == "rollback_failed" and not retry_due(j.d, boot, aborted, reason):
        return
    if st == "armed" or not _must_wait(j.d, boot):
        if C.free_bytes(C.JDIR) < C.BALLAST_RELEASE_BELOW or C.free_bytes(C.TMPDIR) < C.MIN_FREE_WORK \
                or C.disk_short_for_write():
            C.release_ballast()                   # 0.1.46 (review H3): the FIRST step, before anything is written
    if note:
        j.event(note[0], **note[1])
    if st == "armed":                             # never written: nothing to undo
        j.d["state"] = "expired_unapplied"
        j.d["finished_at"] = C.now()
        j.event("ended_without_apply", by=why, aborted=aborted, boot=boot)
        release_sync(j)
        j.save()
        return
    quiet = st == "rollback_blocked" and C.now() - j.d.get("blocked_logged", 0) < 60
    if not quiet:                     # a long foreign lock must not grow the journal by two events every 5 s
        j.event("abort_requested" if aborted else "reboot_during_window" if boot else
                "deadline_reached_without_confirmation", by=why)
    j.d["rollback_reason"] = reason or ("aborted" if aborted else "reboot" if boot else "deadline")
    attempts_before = j.d.get("attempts", 0)
    j.d.pop("rollback_failure", None)
    try:
        rollback(j, why, boot=boot)
        j.d.pop("blocked_since", None)
    except ConfigLockBusy as e:
        j.d["attempts"] = attempts_before                 # waiting is not a failed attempt
        j.d["state"] = "rollback_blocked"
        disk, late = isinstance(e, DiskFull), isinstance(e, BudgetSpent)
        kind = "disk_full" if disk else "boot_budget" if late else "config_lock"
        holders = [] if disk or late else config_openers()
        first = "blocked_since" not in j.d or j.d.get("blocked_reason") != kind
        j.d["blocked_reason"] = kind
        j.d.setdefault("blocked_since", C.now())
        if first or C.now() - j.d.get("blocked_logged", 0) >= 60:
            j.d["blocked_logged"] = C.now()
            j.event("rollback_blocked_disk_full" if disk else "rollback_deferred_boot_budget" if late else
                    "rollback_blocked_config_lock", detail=str(e), holders=holders, by=why)
        j.d["blocked_retries"] = j.d.get("blocked_retries", 0) + 1
        if first:
            C.alert(op_id, "rollback_blocked_by_disk_full" if disk else "rollback_deferred_boot_budget" if late else
                    "rollback_blocked_by_config_lock", holders=holders, detail=str(e),
                    note=("nothing written; free disk space on the firewall; retrying every 5 s / every minute" if disk else
                          "not finished during boot; the start hook and the minute sweep continue the rollback" if late else
                          "nothing written; the lock is not broken by Guarded Change; retrying every 5 s / every minute"))
    except Exception as e:  # noqa: BLE001 - never silent
        import traceback
        j.d["state"] = "rollback_failed"
        j.d["rollback_failure"] = {"code": "ROLLBACK_EXCEPTION", "error": f"{type(e).__name__}: {e}"}
        j.event("ROLLBACK_EXCEPTION", error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1200:])
    if j.d.get("state") == "rollback_failed":
        note_failure(j)
        if C.firmware_busy():                             # 0.1.46: a running update does not count as a failure
            j.d["attempts"] = attempts_before
            j.d.pop("next_retry_ts", None)
    else:
        j.d.pop("next_retry_ts", None)
    # 0.1.37 (review): the sync runs again only after a CLEAN end (rolled back, never applied). After "failed",
    # "conflict" or "neutralized" an unconfirmed or foreign value may still be configured - copying it to the HA
    # peer would spread it; the target stays held until a person's resolution is verified by the firewall.
    if j.d.get("state") in SUCCESS:
        release_sync(j)
    check_overdue(j)
    j.save()


def _blocked_text(d):
    if d.get("state") != "rollback_blocked":
        return d.get("state")
    return {"disk_full": "disk full", "boot_budget": "boot time budget used up"}.get(
        d.get("blocked_reason"), "config lock held by another process")


def live_alarms():
    """0.1.46 (review H3): what is wrong RIGHT NOW, computed on request and returned by `info` - on a full disk neither
    the journal nor the alarm stream can be written."""
    out = []
    ops = [d for d in open_ops() if not d.get("unreadable")]
    short = C.disk_short_for_write()
    for d in ops:
        if d["state"] != "armed" and C.now() > d["deadline_ts"] + OVERDUE_GRACE:
            out.append({"alert": "rollback_overdue", "op_id": d["op_id"], "state": d["state"], "reason": _blocked_text(d),
                        "seconds_after_deadline": round(C.now() - d["deadline_ts"], 1)})
        if short:
            out.append({"alert": "disk_full", "op_id": d["op_id"], "state": d["state"], "reason": short})
    return out


def check_overdue(j):
    """Deadline + grace passed and the change is still not proven rolled back: own alarm, once (shown in OPNexus)."""
    d = j.d
    if d.get("state") in OPEN and d.get("state") != "armed" and C.now() > d["deadline_ts"] + OVERDUE_GRACE \
            and not d.get("overdue_since"):
        d["overdue_since"] = C.now()
        j.event("rollback_overdue", seconds_after_deadline=round(C.now() - d["deadline_ts"], 1), state=d["state"])
        C.alert(d["op_id"], "rollback_overdue", state=d["state"], seconds_after_deadline=round(C.now() - d["deadline_ts"], 1),
                reason=_blocked_text(d))


def monitor_once(op_id, seen):
    """Detect foreign changes during the window (GUI/API/other tool): alert early, never act."""
    try:
        mt = os.stat("/conf/config.xml").st_mtime
    except OSError:
        return
    if mt == seen.get("mtime"):
        return
    seen["mtime"] = mt
    d = read(op_id)
    if d.get("state") != "applied":
        return
    fc = T.of(d).foreign_change(d)
    if fc:
        key = json.dumps([fc["fields"], not fc["present"]])
        if seen.get("obj") != key:
            seen["obj"] = key
            jupdate(op_id, lambda j: j.event("foreign_change_on_object", fields=fc["fields"], rule_present=fc["present"]))
            C.alert(op_id, "foreign_change_on_guarded_change_object", fields=fc["fields"], rule_present=fc["present"],
                    classes=fc["classes"])
    fp = C.ruleset_fingerprint()
    if d.get("applied_ruleset_fp") and fp != d["applied_ruleset_fp"] and seen.get("fp") != fp:
        seen["fp"] = fp
        jupdate(op_id, lambda j: j.event("ruleset_changed_during_window", ruleset_fp=fp))


def cmd_expire(op_id, now_, monitor):
    deadline = read(op_id)["deadline_ts"]
    if not now_:
        if monitor:
            try:
                with open(readyfile(op_id), "w") as f:
                    f.write(str(os.getpid()))
            except OSError as e:                  # arm then refuses; the timer itself still runs
                C.log("deadman.ready_not_written", op_id=op_id, error=str(e))
        seen = {}
        while C.now() < deadline:
            if monitor:
                try:
                    monitor_once(op_id, seen)
                except Exception as e:  # noqa: BLE001
                    C.log("monitor.error", op_id=op_id, error=str(e))
            if read(op_id).get("state") in FINAL:
                return
            time.sleep(min(2.0, max(0.05, deadline - C.now())))
    state = do_expire(op_id, f"pid {os.getpid()} ({'now' if now_ else 'timer'})")
    while not now_ and state == "rollback_blocked":  # the returned state: on a full disk the journal may lag behind
        time.sleep(BLOCKED_RETRY)                    # dead-man A keeps trying while a foreign process holds the lock
        state = do_expire(op_id, f"pid {os.getpid()} (retry, blocked)")


def verify_pf_after_boot(d, by):
    """Second half of a boot rollback: does the running system match (the change type checks)? Until then the operation
    is not done. None = not verifiable right now: stays pending, the minute sweep retries."""
    res = T.of(d).verify_after_boot(d)
    if res is None:
        C.log("boot.verification_deferred", op_id=d.get("op_id"), by=by)
        return None
    ok, present = res

    def mark(j, ok=ok, present=present):
        if not j.d.get("pf_verification_pending"):
            return
        j.d["pf_verification_pending"] = False
        j.event("start_hook_pf_verification" if by == "start" else "pf_verification_after_boot", pf_ok=ok,
                label_present=present, uptime_s=uptime(), by=by)
        if not ok:
            j.d["state"] = "rollback_failed"          # 0.1.46 (review H5): the sweep tries again
    j = Journal(d["op_id"])
    try:
        j.best_effort = True            # full disk: stays "pending" on the disk (the sweep repeats it), the alarm goes out
        mark(j)
        j.save()
    finally:
        j.close()
    if not ok:
        C.alert(d["op_id"], "ROLLBACK_VERIFICATION_FAILED_AFTER_BOOT", label_present=present)
    return ok


def cmd_sweep():
    # 0.1.6 (review F9): a boot rollback whose start-hook verification did not run (e.g. package removed without
    # scripts, start hook gone) is verified here once the boot has finished
    pend = pending_verification()
    if pend and boot_finished():
        for d in pend:
            try:
                verify_pf_after_boot(d, "sweep")
            except Exception as e:  # noqa: BLE001
                C.log("sweep.verify_error", op_id=d.get("op_id"), error=str(e))
    for d in open_ops():
        if d.get("unreadable"):
            continue                                  # alarmed by all_journals; needs a person on the firewall
        overdue = C.now() > d["deadline_ts"] + 5
        retry = d.get("state") in ("rollback_failed", "rollback_blocked")
        if (overdue or retry) and (d.get("state") != "rollback_failed" or retry_due(d)):
            C.log("sweep.expire", op_id=d["op_id"], state=d["state"])
            try:
                do_expire(d["op_id"], "sweep (cron)")
            except Exception as e:  # noqa: BLE001 - one broken journal must not stop the others
                C.alert(d["op_id"], "sweep_error", error=f"{type(e).__name__}: {e}")
    retry_syncs()
    try:
        prune()
    except Exception as e:  # noqa: BLE001 - housekeeping never stops the sweep
        C.log("sweep.prune_error", error=f"{type(e).__name__}: {e}")
    runtime_cleanup()


def _older(path, seconds):
    try:
        return C.now() - os.path.getmtime(path) > seconds
    except OSError:
        return False


def _drop(path):
    try:
        os.remove(path)
    except OSError:
        pass


def archive_journals(js):
    """M12: ended operations leave the directory every command reads. Nothing that still needs attention moves."""
    for d in js:
        if d.get("unreadable") or d.get("state") not in FINAL or d.get("pf_verification_pending") \
                or d.get("sync_hold_active"):
            continue
        if d.get("state") in ("conflict", "neutralized", "failed") and not (d.get("resolution") or {}).get("verified_at"):
            continue
        path = os.path.join(C.OPS, f"{d.get('op_id')}.json")
        ended = d.get("finished_at") or d.get("confirmed_at") or d.get("created")
        if not os.path.exists(path) or not (C.now() - ended > ARCHIVE_AFTER_S if ended else _older(path, ARCHIVE_AFTER_S)):
            continue
        os.makedirs(archive_dir(), mode=0o700, exist_ok=True)
        os.replace(path, os.path.join(archive_dir(), f"{d['op_id']}.json"))
        _drop(path + ".lock")
        C.log("journal.archived", op_id=d["op_id"], state=d.get("state"))


def prune():
    """0.1.46 (review H4): probe jobs, per-operation logs, pid files and left-over secret files do not pile up."""
    import gc_probe
    gc_probe.prune_jobs()
    js = all_journals()
    archive_journals(js)
    states = {d.get("op_id"): d.get("state") for d in js}
    is_open = {k for k, v in states.items() if v not in FINAL}
    for folder, pattern in ((C.LOGDIR, r"^(?:probe-[0-9a-f]{12}|([0-9a-f-]{36})\.deadman-[ab])\.log$"),
                            (C.RUNDIR, r"^([0-9a-f-]{36})\.deadman-[ab]\.pid$")):
        for name in os.listdir(folder) if os.path.isdir(folder) else []:
            m = re.match(pattern, name)
            path = os.path.join(folder, name)
            if not m or (m.group(1) and m.group(1) in is_open):
                continue
            empty = os.path.exists(path) and os.path.getsize(path) == 0
            if _older(path, 86400 if empty or folder == C.RUNDIR else 14 * 86400):
                _drop(path)
    for name in os.listdir(C.JDIR):
        m = re.match(r"^([0-9a-f-]{36})(?:\.p\d+)?\.vippw$", name)
        if m and states.get(m.group(1), "gone") in SUCCESS | {"gone"} and _older(os.path.join(C.JDIR, name), 86400):
            _drop(os.path.join(C.JDIR, name))


def cmd_quarantine(op_id, note):
    """M12: a journal that cannot be read blocks new operations for ever. An admin may move it aside - only when a
    firewall-wide verification finds nothing else wrong."""
    with C.FileLock(GUARD_LOCK, timeout=LOCK_TIMEOUT):
        if not any(d.get("op_id") == op_id and d.get("unreadable") for d in all_journals()):
            raise Refused("bad_state", "only an unreadable journal can be quarantined")
        res = cmd_verify(None)
        # 0.1.47 (review 2, N5): a held HA sync target must not block this - it is often held only BECAUSE this journal
        # is unreadable ("another operation is open"); it is put back right after the journal was moved aside
        other = [p for p in res["problems"] if p != "unreadable journal(s)" and not p.startswith("HA sync ")]
        if other:
            raise Refused("bad_state", "the firewall does not verify clean: " + "; ".join(other), problems=other)
        qdir = os.path.join(C.OPS, "quarantine")
        os.makedirs(qdir, mode=0o700, exist_ok=True)
        os.replace(os.path.join(C.OPS, f"{op_id}.json"), os.path.join(qdir, f"{op_id}.json"))
        C.syslog("user.crit", C.log("journal.quarantined", op_id=op_id, note=note[:300]))
        retry_syncs()                      # releases only the targets of operations that ended cleanly
        held = [d["op_id"] for d in all_journals() if d.get("sync_hold_active")]
    runtime_cleanup()
    return {"quarantined": os.path.join(qdir, f"{op_id}.json"), "ha_sync_still_held": held}


def _before_boot_rollback():
    """What the journal notes about the moment of the early hook. Informational: it must neither stop nor delay the
    rollback (0.1.48)."""
    out = {"pf_status": [], "pf_rules_loaded": None, "uptime_s": None}
    try:
        out["pf_status"] = C.sh("/sbin/pfctl", "-si", timeout=PF_INFO_TIMEOUT).stdout.splitlines()[:1]
        out["pf_rules_loaded"] = len(C.sh("/sbin/pfctl", "-P", "-sr", timeout=PF_INFO_TIMEOUT).stdout.splitlines())
        out["uptime_s"] = uptime()
    except (OSError, subprocess.SubprocessError) as e:
        C.log("boot.pf_unreadable", error=str(e)[:200])
    return out


def cmd_recover(mode):
    out = []
    if mode == "early":
        # rc.syshook early: BEFORE rc.bootup loads the first ruleset. Every unconfirmed change is restored to its last
        # confirmed state in config.xml regardless of the remaining deadline; the operation ends.
        C.set_budget(C.EARLY_BUDGET_S)          # 0.1.48: between rollback steps, see gc_types.check_budget
        seen = _before_boot_rollback()
        for d in open_ops():
            if d.get("unreadable"):
                continue
            try:
                # nothing may be written before do_expire has given the reserved space back (0.1.47, review 2, N1)
                do_expire(d["op_id"], "early boot hook (before first ruleset load)", boot=True,
                          note=("early_boot_hook", seen))
            except Exception as e:  # noqa: BLE001 - one broken journal must not stop the others
                C.alert(d["op_id"], "early_hook_error", error=f"{type(e).__name__}: {e}")
            out.append(d["op_id"])
    elif mode == "start":
        for d in pending_verification():
            try:
                verify_pf_after_boot(d, "start")
            except Exception as e:  # noqa: BLE001 - must not keep the open operations below from their rollback
                C.alert(d["op_id"], "start_hook_error", error=f"{type(e).__name__}: {e}")
            out.append(d["op_id"])
        for d in open_ops():                              # e.g. the early hook could not run
            if d.get("unreadable"):
                continue
            try:
                do_expire(d["op_id"], "start boot hook")
            except Exception as e:  # noqa: BLE001
                C.alert(d["op_id"], "start_hook_error", error=f"{type(e).__name__}: {e}")
            out.append(d["op_id"])
    elif mode == "cleanup":
        pass
    elif mode in ("pkg-pre-remove", "pkg-post-install"):
        # package update/removal never leaves an open operation unguarded: roll it back NOW, while the scripts exist
        for d in open_ops():
            C.alert(d["op_id"], "package_lifecycle_rollback", mode=mode, state_before=d["state"])
            do_expire(d["op_id"], f"package {mode}: open operations are rolled back before files are replaced", reason="package")
            out.append(_no_secrets(read(d["op_id"])))
    C.set_budget(None)
    runtime_cleanup()
    return out


def uptime():
    m = re.search(r"sec = (\d+)", C.sh("/sbin/sysctl", "-n", "kern.boottime").stdout)
    return round(C.now() - int(m.group(1)), 1) if m else None


# ------------------------------------------------------------------ views

MANUAL = {        # generic texts; a change type gives its own wording (gc_type_rule.MANUAL) where it has one
    "unreadable": "The journal file of this operation cannot be read. Guarded Change keeps the runtime guard and refuses new "
                  "operations; check /conf/guardedchange/ops/<op_id>.json and the changed object by hand on the firewall.",
    "conflict": "Somebody else changed the object during the window. Guarded Change reverted NOTHING (all-or-nothing). "
                "Compare the three columns, decide in OPNsense which values are right, apply, then acknowledge the "
                "conflict in OPNexus.",
    "neutralized": "Guarded Change's new object was edited by somebody else. It was DISABLED (not deleted) to keep their "
                   "edit. Delete or re-enable it deliberately in OPNsense, then acknowledge in OPNexus.",
    "failed": "The rollback could not be completed or verified. The unconfirmed change may still be active. Restore the "
              "previous values shown here by hand in OPNsense, apply, verify, then acknowledge.",
    "rollback_failed": "A rollback attempt failed; the guard keeps retrying (with growing pauses, and at every boot). Fix "
                       "the cause on the firewall, or restore the previous values by hand and resolve the operation.",
    "rollback_blocked": "Another process holds OPNsense's configuration lock, the disk is full, or the rollback was not "
                        "finished within the time of the early boot hook (see the last event; it continues after the boot). "
                        "Guarded Change does not break foreign locks. The guard retries every 5 s. "
                        "End the holder or free disk space - until then no maximum rollback time is guaranteed.",
    "apply_failed": "OPNsense refused the change; nothing was applied.",
    "arm_failed": "The rollback guard could not be armed; nothing was applied.",
}


def _no_secrets(d):
    """0.1.29: nothing under "secrets" (e.g. the file of a CARP password) ever leaves the firewall - also not in parts."""
    v = {k: val for k, val in d.items() if k not in ("token_sha256", "secrets")}
    if isinstance(v.get("parts"), list):
        v["parts"] = [{k: val for k, val in p.items() if k != "secrets"} if isinstance(p, dict) else p for p in v["parts"]]
    return v


def status_view(d, note=None):
    v = _no_secrets(d)
    v["level"] = level_of(d)
    v["note"] = note
    v["now"] = round(C.now(), 3)
    v["seconds_left"] = round(d["deadline_ts"] - C.now(), 1) if d.get("state") in OPEN else None
    # 0.1.6 (review F9): a boot rollback is final only after the loaded ruleset was verified
    v["final"] = d.get("state") in FINAL and not d.get("pf_verification_pending")
    v["success"] = v["final"] and d.get("state") in SUCCESS
    v["needs_manual_action"] = d.get("state") in ("conflict", "neutralized", "failed", "rollback_failed", "rollback_blocked",
                                                  "unreadable") \
        and not d.get("resolution")
    v["overdue"] = d.get("state") in OPEN and d.get("state") != "armed" and C.now() > d["deadline_ts"] + OVERDUE_GRACE
    try:
        typ = T.of(d)
    except Refused:
        typ = None
    v["manual_action"] = (typ.manual(d.get("state")) if typ else None) or MANUAL.get(d.get("state"))
    if d.get("state") in OPEN:
        v["deadmen"] = deadman_status(d["op_id"])
    if d.get("state") in ("applied", "conflict", "neutralized", "failed", "rollback_failed", "rollback_blocked", "applying") or note:
        v["comparison"] = typ.compare(d) if typ else {"error": "unsupported change type"}
    return v


def cmd_lockcheck(uuid):
    for d in open_ops():
        if d.get("unreadable"):                   # unknown content: every object counts as locked
            return {"locked": True, "op_id": d["op_id"], "state": "unreadable", "deadline_ts": None}
        try:
            ids = T.of(d).object_ids(d)
        except Refused:
            return {"locked": True, "op_id": d["op_id"], "state": d["state"], "deadline_ts": d.get("deadline_ts")}
        if uuid in ids:
            return {"locked": True, "op_id": d["op_id"], "state": d["state"], "deadline_ts": d["deadline_ts"]}
    return {"locked": False}


def emit(obj, code=0):
    print(json.dumps(obj, default=str))
    sys.exit(code)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("arm").add_argument("spec")
    for n in ("apply", "status", "confirm", "abort", "ack", "resolve", "expire"):
        p = sub.add_parser(n)
        p.add_argument("--op-id", required=(n != "status"))
        if n in ("apply", "confirm", "abort", "ack", "resolve"):
            p.add_argument("--token", required=True)
        if n == "confirm":
            p.add_argument("--ruleset-fp", required=True)
        if n == "abort":
            p.add_argument("--reason", default="")
        if n in ("ack", "resolve"):
            p.add_argument("--note", default="")
        if n == "expire":
            p.add_argument("--now", action="store_true")
            p.add_argument("--monitor", action="store_true")
    r = sub.add_parser("recover")
    g = r.add_mutually_exclusive_group(required=True)
    for m in ("early", "start", "pkg-pre-remove", "pkg-post-install", "cleanup"):
        g.add_argument("--" + m, action="store_const", const=m, dest="mode")
    sub.add_parser("lockcheck").add_argument("--uuid", required=True)
    q = sub.add_parser("quarantine")
    q.add_argument("--op-id", required=True)
    q.add_argument("--note", default="")
    for n in ("sweep", "alerts", "list"):
        sub.add_parser(n)
    a = ap.parse_args()
    if getattr(a, "op_id", None) and not C.OP_ID_RE.match(a.op_id):
        emit({"status": "refused", "code": "bad_request", "detail": "bad op id"}, 1)
    if getattr(a, "op_id", None) and a.cmd != "arm" and not os.path.exists(jpath(a.op_id)):
        emit({"status": "refused", "code": "unknown_operation", "detail": "no such operation on this firewall"}, 4)
    C.ensure_dirs()
    try:
        if a.cmd == "arm":
            emit({"status": "ok", "operation": cmd_arm(json.load(open(a.spec)))})
        elif a.cmd == "apply":
            emit({"status": "ok", "operation": cmd_apply(a.op_id, a.token)})
        elif a.cmd == "confirm":
            emit({"status": "ok", "operation": cmd_confirm(a.op_id, a.token, a.ruleset_fp)})
        elif a.cmd == "abort":
            emit({"status": "ok", "operation": cmd_abort(a.op_id, a.token, a.reason)})
        elif a.cmd == "ack":
            emit({"status": "ok", "operation": cmd_ack(a.op_id, a.token, a.note)})
        elif a.cmd == "resolve":
            emit({"status": "ok", **cmd_resolve(a.op_id, a.token, a.note)})
        elif a.cmd == "expire":
            cmd_expire(a.op_id, a.now, a.monitor)
        elif a.cmd == "sweep":
            cmd_sweep()
        elif a.cmd == "recover":
            res = cmd_recover(a.mode)
            bad = [x for x in res if isinstance(x, dict) and x.get("state") not in SUCCESS | {"neutralized", "conflict"}]
            emit({"status": "ok" if not bad else "failed", "mode": a.mode, "handled": res}, 1 if bad else 0)
        elif a.cmd == "status":
            if a.op_id:
                emit({"status": "ok", "operation": status_view(read(a.op_id))})
            ops = [status_view(d) for d in open_ops()]
            emit({"status": "ok", "open": ops}, 2 if any(o["needs_manual_action"] for o in ops) else 0)
        elif a.cmd == "list":
            js = sorted(all_journals(), key=lambda d: d.get("created", 0), reverse=True)[:50]
            emit({"status": "ok", "operations": [{k: d.get(k) for k in ("op_id", "state", "created", "deadline_ts",
                                                                          "finished_at", "uuid", "rollback_reason")}
                                                 for d in js]})
        elif a.cmd == "alerts":
            emit({"status": "ok", "alerts": C.alerts_tail(200)})          # 0.1.11: tolerant of broken lines
        elif a.cmd == "quarantine":
            emit({"status": "ok", **cmd_quarantine(a.op_id, a.note)})
        elif a.cmd == "lockcheck":
            res = cmd_lockcheck(a.uuid)
            emit({"status": "ok", **res}, 3 if res["locked"] else 0)
    except Refused as e:
        C.log("refused", cmd=a.cmd, op_id=getattr(a, "op_id", None), code=e.code, detail=e.detail)
        emit({"status": "refused", "code": e.code, "detail": e.detail, **e.kv}, 5)


if __name__ == "__main__":
    main()
