"""Guarded Change alpha - shared constants and helpers (OPNsense 26.7.10 only).

Directories
  /conf/guardedchange            persistent (same file system as config.xml, survives a RAM-disk /var):
                              ops/<op_id>.json journals, ALERTS.jsonl, guard.lock, LAB_MODE / LAB_FAULTS.json
  /var/run/guardedchange         volatile: shim state files, probe jobs, dead-man pid files
  /var/log/guardedchange         guardedchange.log (JSON lines, size-capped), dead-man logs
"""
import fcntl
import glob
import hashlib
import json
import os
import random
import re
import stat
import subprocess
import time

PLUGIN_VERSION = "0.1.58"
API_VERSION = 1
SUPPORTED_OPNSENSE = ("26.7.10", "26.7.10p2", "26.7.11p3")   # exact versions this alpha was tested on; per version the
# rule forms as `pfctl -sr` prints them: tests/fixtures/pf_<version>.json (0.1.12: + 26.7.10p2, 0.1.54: + 26.7.11p3)
SUPPORTED_FREEBSD_PREFIX = "15.1-RELEASE"

HERE = os.path.dirname(os.path.abspath(__file__))
PYTHON = "/usr/local/bin/python3"
PHP = "/usr/local/bin/php"
JDIR = "/conf/guardedchange"
OPS = os.path.join(JDIR, "ops")
RUNDIR = "/var/run/guardedchange"
LOGDIR = "/var/log/guardedchange"
LOGFILE = os.path.join(LOGDIR, "guardedchange.log")
ALERTS = os.path.join(JDIR, "ALERTS.jsonl")
# 0.1.7: every alert gets a sequence number of its stream (monotonic, persisted, under a lock). OPNexus reads "after
# sequence N" - never by time, so a clock difference cannot hide an alert. The stream id changes only when the alert
# history itself is gone (new install, file deleted): OPNexus then sees a reset instead of silently missing alerts.
ALERT_SEQ = os.path.join(JDIR, "ALERTS.seq")
ALERT_STREAM = os.path.join(JDIR, "ALERTS.stream")
ALERT_LOCK = os.path.join(JDIR, "ALERTS.lock")
ALERT_PAGE = 500
LAB_MODE = os.path.join(JDIR, "LAB_MODE")
LAB_FAULTS = os.path.join(JDIR, "LAB_FAULTS.json")
CRON_FILE = "/usr/local/etc/cron.d/guardedchange"
HOOK_EARLY = "/usr/local/etc/rc.syshook.d/early/50-guardedchange"
HOOK_START = "/usr/local/etc/rc.syshook.d/start/99-guardedchange"
# Runtime guard of an OPEN operation (0.1.5): a copy of the scripts plus its own cron entry and boot hooks, written at
# arm time and removed when no operation is open any more. These files are NOT package files, so removing or
# replacing the package (with or without its scripts, e.g. `pkg delete -D`) can never leave an open operation without
# its guard. See docs/BERICHT_ALPHA.md, Deinstallation.
RT_ROOT = os.path.join(JDIR, "runtime")
RT_CRON = "/usr/local/etc/cron.d/guardedchange-open-op"
RT_EARLY = "/usr/local/etc/rc.syshook.d/early/49-guardedchange-open-op"
RT_START = "/usr/local/etc/rc.syshook.d/start/98-guardedchange-open-op"
RT_STOP = "/usr/local/etc/rc.syshook.d/stop/02-guardedchange-open-op"
CONFIG_XML = "/conf/config.xml"
# 0.1.46 (review H3): a full disk must never stop a rollback. Guarded Change refuses to arm and to write below the free
# space below, and keeps a ballast file of allocated, incompressible bytes while an operation is open; a rollback on a
# short disk deletes it first. OPNsense writes config.xml in place (truncate, then write), so nothing is saved at all
# when there is not enough room for it.
MIB = 1024 * 1024
MIN_FREE_CONF = 500 * MIB                       # /conf (config.xml, its backups, the journals)
MIN_FREE_WORK = 32 * MIB                        # /var/log, /var/run, /tmp
BALLAST = os.path.join(JDIR, "ballast")
BALLAST_BYTES = 64 * MIB
BALLAST_RELEASE_BELOW = 256 * MIB               # a rollback with less free space than this releases the ballast first
MIN_FREE_WRITE = 16 * MIB                       # never save config.xml with less (or 4x its size, if larger)
# 0.1.47 (review 2, N4): /tmp can be a file system of its own (RAM disk, ZFS dataset) that the ballast in /conf does
# not help. There a rollback needs little (the ruleset files), and a second, small reserve file keeps that room for it.
TMPDIR = "/tmp"
TMP_RESERVE = os.path.join(TMPDIR, "guardedchange.reserve")
RULES_DEBUG = os.path.join(TMPDIR, "rules.debug")               # what a filter reload rewrites
RULES_INTERNAL = os.path.join(TMPDIR, "rules_internal.json")
MIN_TMP_WRITE = 2 * MIB                                         # plus twice the ruleset
TMP_RESERVE_MIN = 6 * MIB
ZFS_SYNC_WAIT = 20                                              # seconds; then the sync is abandoned, never waited for
STOP_SYNC_WAIT = 8                                              # the same in the stop hook (the hook itself ends after 15 s)
# 0.1.48 (boot hang analysis, F4): no call waits without a limit, and the early boot hook has a budget for the whole run
KILL_WAIT_S = 5                                                 # after SIGKILL; a process stuck in the kernel cannot die
LOGGER_TIMEOUT = 5
EARLY_BUDGET_S = 300                                            # checked between rollback steps, never cuts a running one
BUSY_RECHECK_S = 1.0                                            # pause (0.5 to 1.5 times, random) before asking again
# OPNsense's include_path (php.ini, rc.boot.d/recover, before 26.7.11 rc.subr.d): passed to every PHP helper, so that a rollback does not depend on
# php.ini - OPNsense's boot can leave that file empty on a full disk
PHP_INCLUDE_PATH = ("/usr/local/etc/inc:/usr/local/www:/usr/local/opnsense/mvc:/usr/local/opnsense/contrib:"
                    "/usr/local/share/pear:/usr/local/share")
LOG_CAP = 5 * 1024 * 1024
ALERT_CAP = 2 * 1024 * 1024
OP_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def now():
    return time.time()


def ensure_dirs():
    """The journal directories must exist. The volatile ones are tried only: after a reboot with a full disk they may be
    missing and not creatable, and that must not stop the boot hook's rollback (0.1.47, review 2, N1)."""
    for d, mode in ((JDIR, 0o700), (OPS, 0o700)):
        os.makedirs(d, mode=mode, exist_ok=True)
    for d, mode in ((RUNDIR, 0o700), (LOGDIR, 0o750)):
        try:
            os.makedirs(d, mode=mode, exist_ok=True)
        except OSError:
            pass


# ------------------------------------------------------------------ disk space (0.1.46, review H3)

def free_bytes(path):
    """Free bytes for root on the file system of `path` (or of its closest existing parent)."""
    while path != "/" and not os.path.exists(path):
        path = os.path.dirname(path)
    st = os.statvfs(path)
    return st.f_bavail * st.f_frsize


def ballast_size():
    try:
        return os.path.getsize(BALLAST)
    except OSError:
        return 0


def _floor(default):
    """LAB ONLY: fault "min_free_mb" replaces the limits (to test the refusals without filling a disk)."""
    f = lab_faults().get("min_free_mb")
    return int(f) * MIB if f is not None else default


def disk_status():
    """Free space against the limits for STARTING something. Our own ballast counts as free: it is given back."""
    out, problems = {}, []
    for path, need in ((JDIR, MIN_FREE_CONF), (LOGDIR, MIN_FREE_WORK), (RUNDIR, MIN_FREE_WORK), (TMPDIR, MIN_FREE_WORK)):
        need = _floor(need)
        try:
            free = free_bytes(path) + (ballast_size() if path == JDIR else tmp_reserve_size() if path == TMPDIR else 0)
        except OSError as e:
            problems.append(f"free space of {path} cannot be read: {e}")
            continue
        out[path] = {"free_mb": free // MIB, "required_mb": need // MIB}
        if free < need:
            problems.append(f"only {free // MIB} MB free for {path}; Guarded Change needs {need // MIB} MB")
    return {"paths": out, "problems": problems}


def write_floor():
    """What a save of config.xml needs at the very least (the file, its backup copy, the ruleset files)."""
    try:
        size = os.path.getsize(CONFIG_XML)
    except OSError:
        size = 0
    return max(MIN_FREE_WRITE, 4 * size)


def _size(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def tmp_floor():
    """0.1.47 (N4): what a rollback writes to /tmp - the ruleset twice (new and previous copy) and a little more.
    config.xml is not there."""
    return MIN_TMP_WRITE + 2 * _size(RULES_DEBUG) + _size(RULES_INTERNAL)


def conf_short_for_write():
    """None, or why the file system of config.xml / the journals has no room for a configuration write."""
    need = write_floor()
    for path in (os.path.dirname(CONFIG_XML), JDIR):
        try:
            free = free_bytes(path)
        except OSError:
            continue
        if free < need:
            return f"only {free // MIB} MB free for {path}, a configuration write needs {need // MIB} MB"
    return None


def disk_short_for_write():
    """None, or why a configuration write must not be attempted now."""
    short = conf_short_for_write()
    if short:
        return short
    need = tmp_floor()
    try:
        free = free_bytes(TMPDIR)
    except OSError:
        return None
    if free < need:
        return f"only {free // 1024} kB free for {TMPDIR}, a filter reload needs {need // 1024} kB"
    return None


def tmp_is_separate():
    try:
        return os.stat(TMPDIR).st_dev != os.stat(JDIR).st_dev
    except OSError:
        return False


def tmp_reserve_size():
    """Size of OUR reserve file in /tmp (a regular file of this user; anything else counts as absent)."""
    try:
        st = os.lstat(TMP_RESERVE)
    except OSError:
        return 0
    return st.st_size if stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() else 0


def tmp_reserve_ok():
    return not tmp_is_separate() or tmp_reserve_size() >= tmp_floor()


def _write_reserve(fd, size):
    try:
        left = size                                 # random bytes: a compressing file system must really allocate them
        while left:
            left -= os.write(fd, os.urandom(min(left, 4 * MIB)))
        os.fsync(fd)
    finally:
        os.close(fd)


def ensure_tmp_reserve():
    """Only where /tmp is its own file system. /tmp is world-writable: the file is always created new (O_EXCL,
    O_NOFOLLOW), a planted link is removed, never followed."""
    if not tmp_is_separate():
        return True
    want = max(TMP_RESERVE_MIN, 2 * tmp_floor())
    have = tmp_reserve_size()
    if have >= want:
        return True
    try:
        if free_bytes(TMPDIR) + have < want + tmp_floor():
            return tmp_reserve_ok()
        remove_tmp_reserve()
        _write_reserve(os.open(TMP_RESERVE, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), want)
    except OSError as e:
        log("tmp_reserve.not_created", error=str(e))
        remove_tmp_reserve()
        return False
    return True


def _ensure_conf_ballast():
    if ballast_size() == BALLAST_BYTES:
        return True
    try:
        ensure_dirs()
        if free_bytes(JDIR) + ballast_size() < BALLAST_BYTES + write_floor():
            return False
        _write_reserve(os.open(BALLAST, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), BALLAST_BYTES)
    except OSError as e:
        log("ballast.not_created", error=str(e))
        _remove_own(BALLAST)
        return False
    return True


def ensure_ballast():
    """Create the reserved space of a rollback (ballast, and the one of /tmp). False: not possible."""
    conf = _ensure_conf_ballast()
    return ensure_tmp_reserve() and conf


def _remove_own(path):
    """Exactly this one file of ours (a link is removed, never what it points to)."""
    try:
        os.remove(path)
        return True
    except OSError:
        return False


def remove_tmp_reserve():
    return _remove_own(TMP_RESERVE)


def remove_ballast():
    """Both reserves. True if one of them was there."""
    a, b = _remove_own(BALLAST), remove_tmp_reserve()
    return a or b


def filesystem_of(path):
    """(type, source) of the file system that holds `path`, from `mount -p`; (None, None) if unknown."""
    best = None
    for line in sh("/sbin/mount", "-p", timeout=10).stdout.splitlines():
        p = line.split()
        if len(p) >= 3 and (path == p[1] or path.startswith(p[1].rstrip("/") + "/")) and \
                (best is None or len(p[1]) >= len(best[1])):
            best = p
    return (best[2], best[0]) if best else (None, None)


def run_bounded(cmd, wait_s):
    """Run a command that may hang in the kernel (sync on a suspended pool): after `wait_s` it is killed and NOT waited
    for - subprocess.run() would wait for ever for a process that cannot die. False: it did not end in time."""
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
    try:
        p.wait(wait_s)
        return True
    except subprocess.TimeoutExpired:
        p.kill()
        log("command.abandoned", cmd=" ".join(cmd), waited_s=wait_s)
        return False


def commit_frees(wait_s=None):
    """ZFS returns the space of a deleted file only when the transaction group that freed it is committed; on a full
    pool that was measured to take more than 60 s on its own (lab fw-5), with `zpool sync` it is there at once.
    0.1.47 (N8): only the pool that holds /conf - never os.sync()/`zpool sync` over all pools, where a suspended
    foreign pool (USB, backup disk) hangs the caller."""
    try:
        fstype, source = filesystem_of(os.path.dirname(CONFIG_XML))
    except (OSError, subprocess.SubprocessError):
        fstype, source = None, None
    cmd = ["/sbin/zpool", "sync", source.split("/")[0]] if fstype == "zfs" else ["/bin/sync"]
    try:
        run_bounded(cmd, wait_s or ZFS_SYNC_WAIT)
    except OSError:
        pass


def release_ballast(wait_s=10):
    """Give the reserved space back to a rollback: delete the reserve of the file system that is short and wait until it
    shows the room. Never raises. False: there was nothing to delete."""
    try:
        removed = False
        if free_bytes(JDIR) < BALLAST_RELEASE_BELOW or conf_short_for_write():
            removed = _remove_own(BALLAST)
        if free_bytes(TMPDIR) < MIN_FREE_WORK:
            removed = remove_tmp_reserve() or removed
        if not removed and not disk_short_for_write():
            return False
        commit_frees()                               # also picks up what was freed since (ballast, or somebody's cleanup)
        t0 = now()
        while removed and disk_short_for_write() and now() - t0 < wait_s:
            time.sleep(0.25)
        log("ballast.released", removed=removed, free_mb=free_bytes(JDIR) // MIB, waited_s=round(now() - t0, 1))
        return removed
    except OSError:
        return False


def release_at_shutdown():
    """0.1.48 (boot hang analysis, fix 1), called by the stop hooks: OPNsense rewrites system files early in its own
    boot, before any plugin hook can run, and a completely full disk makes that fail. So a reserve that is still there
    is given back while the system runs, if the disk is short. Deletes nothing but Guarded Change's own reserve files.
    Never raises. False: nothing was deleted."""
    try:
        conf, tmp = ballast_size(), tmp_reserve_size()     # tmp: only a regular file of our own user counts
        if not conf and not tmp:
            return False
        below = lab_faults().get("stop_release_below_mb")          # LAB ONLY: "short" without filling a disk
        below = int(below) * MIB if below is not None else BALLAST_RELEASE_BELOW
        free = free_bytes(JDIR)
        if free >= below and free_bytes(TMPDIR) >= MIN_FREE_WORK:
            return False
        removed = bool(conf) and _remove_own(BALLAST)
        if tmp:
            removed = remove_tmp_reserve() or removed
        if removed:
            commit_frees(STOP_SYNC_WAIT)
            log("ballast.released_at_shutdown", free_mb_before=free // MIB, free_mb=free_bytes(JDIR) // MIB)
        return removed
    except (OSError, ValueError):
        return False


def _ask_firmware_busy():
    try:
        return sh("/usr/local/sbin/configctl", "firmware", "running", timeout=20).stdout.strip().lower() == "busy"
    except (OSError, subprocess.TimeoutExpired):
        return False


def firmware_busy():
    """0.1.46: True while OPNsense installs or updates packages (`configctl firmware running`).
    0.1.48: OPNsense answers this with a test lock, so two questions at the same moment see each other. "busy" counts
    only if it is still the answer after a short pause (random, so that two callers do not collide again)."""
    if not _ask_firmware_busy():
        return False
    time.sleep(BUSY_RECHECK_S * (0.5 + random.random()))
    return _ask_firmware_busy()


def _cap(path, limit):
    try:
        if os.path.getsize(path) > limit:
            os.replace(path, path + ".1")
    except OSError:
        pass


def log(msg, **kv):
    """One JSON line to guardedchange.log (and stderr for interactive use). Never raises."""
    rec = {"t": round(now(), 3), "pid": os.getpid(), "msg": msg, **kv}
    line = json.dumps(rec, default=str)
    try:
        os.makedirs(LOGDIR, mode=0o750, exist_ok=True)
        _cap(LOGFILE, LOG_CAP)
        with open(LOGFILE, "a") as f:
            f.write(line + "\n")
    except OSError:
        pass
    return rec


def syslog(priority, rec):
    """Never raises and never waits longer than LOGGER_TIMEOUT (0.1.48): a logger that hangs stops no rollback."""
    try:
        run_limited(["logger", "-t", "guardedchange", "-p", priority, json.dumps(rec, default=str)[:900]], LOGGER_TIMEOUT)
    except (OSError, subprocess.SubprocessError):
        pass


def _alert_stream():
    try:
        with open(ALERT_STREAM) as f:
            v = f.read().strip()
            if re.fullmatch(r"[0-9a-f]{32}", v):
                return v
    except OSError:
        pass
    v = os.urandom(16).hex()
    with open(ALERT_STREAM + ".tmp", "w") as f:
        f.write(v)
        f.flush()
        os.fsync(f.fileno())
    os.replace(ALERT_STREAM + ".tmp", ALERT_STREAM)
    return v


def _unreadable(line):
    """0.1.10 (review R6R-02): an unreadable line is delivered as a BLOCKING alarm with a stable id (OPNexus dedups).
    0.1.46 (soak finding): the id depends on the line only, never on the file that holds it - rotation moves a line to
    ALERTS.jsonl.1, and an alarm somebody had already cleared must not come back with a new id and block again. The
    constant name in front keeps the ids of 0.1.10-0.1.45 for lines read from the current file."""
    h = hashlib.sha256(("ALERTS.jsonl\0" + line).encode()).hexdigest()[:24]
    return {"alert": "alert_line_unreadable", "seq": None, "id": f"unreadable:{h}", "raw": line[:200]}


def current_stream():
    """Read-only: the alarm stream id, None if none exists yet (0.1.10, review R6R-10)."""
    try:
        with open(ALERT_STREAM) as f:
            v = f.read().strip()
            return v if re.fullmatch(r"[0-9a-f]{32}", v) else None
    except OSError:
        return None


def _parse_alert_line(line):
    """0.1.11: one alarm line -> dict; anything that is not a JSON object becomes an alert_line_unreadable entry."""
    try:
        r = json.loads(line)
    except ValueError:
        return _unreadable(line)
    return r if isinstance(r, dict) else _unreadable(line)


def alerts_tail(n=200):
    """0.1.11 (rc1 acceptance AS1/W5): the last `n` lines of the current alarm file for the CLI / the old `since` API
    form, read with the same tolerance as the sequenced stream - one broken line no longer breaks the whole list."""
    try:
        with open(ALERTS) as f:
            lines = f.read().splitlines()[-n:]
    except OSError:
        return []
    return [_parse_alert_line(x.strip()) for x in lines if x.strip()]


def _read_alert_lines():
    out = []
    for path in (ALERTS + ".1", ALERTS):
        try:
            with open(path) as f:
                for line in f:
                    line = line.strip()
                    if line:
                        out.append(_parse_alert_line(line))
        except OSError:
            pass
    return out


def _max_seq_in_files(tail=65536):
    """The highest sequence number actually written (tail of ALERTS, else of ALERTS.1) - the counter file alone can
    lag behind after a crash (0.1.10, review R6R-03)."""
    for path in (ALERTS, ALERTS + ".1"):
        try:
            with open(path, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - tail))
                chunk = f.read().decode(errors="replace")
        except OSError:
            continue
        best = 0
        for line in chunk.splitlines():
            m = re.search(r'"seq": (\d+)', line)
            if m:
                best = max(best, int(m.group(1)))
        if best:
            return best
    return 0


def _ensure_newline(path):
    """0.1.10 (R6R-02): a partial last line (crash, full disk) must not swallow the next alarm."""
    try:
        with open(path, "rb+") as f:
            if f.seek(0, os.SEEK_END) == 0:
                return
            f.seek(-1, os.SEEK_END)
            if f.read(1) != b"\n":
                f.write(b"\n")
                f.flush()
                os.fsync(f.fileno())
    except OSError:
        pass


def _fsync_dir(path):
    try:
        fd = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def _alerts_sequenced_locked():
    """Under ALERT_LOCK: the stream id; lines without a sequence number (older plugin versions) get one, continuing
    after the highest number already written. 0.1.10 (R6R-03): a lost counter file never renumbers from 1 under the
    same stream (that would re-use ids OPNexus already has)."""
    stream = _alert_stream()
    if os.path.exists(ALERT_SEQ):
        return stream
    seq = _max_seq_in_files(tail=1 << 30)
    for path in (ALERTS + ".1", ALERTS):
        if not os.path.exists(path):
            continue
        rows, changed = [], False
        with open(path) as f:
            for line in f:
                if line.strip():
                    try:
                        r = json.loads(line)
                    except ValueError:
                        r = None
                    if not isinstance(r, dict):                     # 0.1.11: valid JSON that is no object, too
                        r = {"alert": "alert_line_unreadable", "raw": line.strip()[:200]}
                    if not isinstance(r.get("seq"), int):
                        seq += 1
                        r.update(seq=seq, stream=stream, id=f"{stream}:{seq}")
                        changed = True
                    rows.append(r)
        if changed:
            tmp = path + ".tmp"
            with open(tmp, "w") as f:
                f.write("".join(json.dumps(r, default=str) + "\n" for r in rows))
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
    _write_seq(seq)
    return stream


def _write_seq(seq):
    with open(ALERT_SEQ + ".tmp", "w") as f:
        f.write(str(seq))
        f.flush()
        os.fsync(f.fileno())
    os.replace(ALERT_SEQ + ".tmp", ALERT_SEQ)
    _fsync_dir(ALERT_SEQ)                                       # 0.1.10 (R6R-03): the rename is durable, too


def _last_seq():
    try:
        with open(ALERT_SEQ) as f:
            return int(f.read().strip() or 0)
    except (OSError, ValueError):
        return 0


def alert(op_id, code, **kv):
    """Every non-success outcome and every detected foreign change: ALERTS.jsonl (persistent, sequenced) + syslog."""
    rec = {"t": round(now(), 3), "op_id": op_id, "alert": code, **kv}
    try:
        ensure_dirs()
        try:
            with FileLock(ALERT_LOCK, timeout=30):
                stream = _alerts_sequenced_locked()
                seq = max(_last_seq(), _max_seq_in_files()) + 1     # 0.1.10 (R6R-03): never re-use a number
                rec = {"seq": seq, "stream": stream, "id": f"{stream}:{seq}", **rec}
                _cap(ALERTS, ALERT_CAP)
                _ensure_newline(ALERTS)
                with open(ALERTS, "a") as f:
                    f.write(json.dumps(rec, default=str) + "\n")
                    f.flush()
                    os.fsync(f.fileno())
                _write_seq(seq)              # after the line: a crash in between re-uses the number, never skips a line
        except TimeoutError:
            # never lose an alert: written without a number, reported as "unsequenced" on every read (OPNexus dedups by id)
            rec = {"seq": None, "id": f"unsequenced:{rec['t']}:{os.getpid()}", **rec}
            _ensure_newline(ALERTS)
            with open(ALERTS, "a") as f:
                f.write(json.dumps(rec, default=str) + "\n")
                f.flush()
                os.fsync(f.fileno())
    except OSError:
        pass
    syslog("user.crit", rec)
    log("ALERT", **rec)
    return rec


def alerts_after(after_seq=0, stream=None, limit=ALERT_PAGE):
    """Alerts with a sequence number above `after_seq` of the CURRENT stream (all of them if `stream` is another one),
    oldest first, at most `limit`; plus the bounds OPNexus needs to see gaps (rotated away) and resets."""
    ensure_dirs()
    with FileLock(ALERT_LOCK, timeout=30):
        cur = _alerts_sequenced_locked()
        rows = _read_alert_lines()
        last = _last_seq()
    reset = bool(stream) and stream != cur
    after = 0 if reset else max(0, int(after_seq or 0))
    seqd = sorted((r for r in rows if isinstance(r.get("seq"), int)), key=lambda r: r["seq"])
    page = [r for r in seqd if r["seq"] > after][:limit]
    # 0.1.10 (R6R-02/R6R-11): unsequenced AND unreadable lines, all of them up to 500 (newest kept), with the total
    unseq = [r for r in rows if r.get("seq") is None and str(r.get("id", "")).startswith(("unsequenced:", "unreadable:"))]
    return {"stream": cur, "reset": reset, "oldest_seq": seqd[0]["seq"] if seqd else None, "last_seq": last,
            "alerts": page, "unsequenced": unseq[-500:], "unsequenced_total": len(unseq),
            "more": bool(page) and page[-1]["seq"] < last}


def lab_faults():
    """LAB ONLY: fault injection, active only when LAB_MODE exists (reported by `info`)."""
    if not os.path.exists(LAB_MODE):
        return {}
    try:
        with open(LAB_FAULTS) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def run_limited(cmd, timeout):
    """subprocess.run() with captured output that never waits without a limit (0.1.48): after `timeout` the process is
    killed and waited for only KILL_WAIT_S. One that is stuck in the kernel cannot die, and subprocess.run() would wait
    for it for ever. A killed process runs no further code of its own, so giving up on it changes nothing else."""
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        out, err = p.communicate(timeout=timeout)
    except BaseException:
        p.kill()
        try:
            p.wait(KILL_WAIT_S)
        except subprocess.TimeoutExpired:
            log("command.abandoned", cmd=" ".join(cmd[:5])[:300], waited_s=timeout)
        for pipe in (p.stdout, p.stderr):
            if pipe:
                pipe.close()
        raise
    return subprocess.CompletedProcess(cmd, p.returncode, out, err)


# ------------------------------------------------------------------ time budget (early boot hook)

_budget_end = None


def set_budget(seconds):
    """None: no limit (everything but the early boot hook)."""
    global _budget_end
    _budget_end = None if seconds is None else time.monotonic() + seconds


def budget_left():
    return None if _budget_end is None else max(0.0, _budget_end - time.monotonic())


def budget_spent():
    return budget_left() == 0.0


def sh(*cmd, timeout=60, check=False):
    r = run_limited(cmd, timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} -> {r.returncode}: {r.stderr.strip()[:300]}")
    return r


def write_json_atomic(path, data, mode=0o600):
    """Unique temp file per writer (mkstemp in the same directory): two writers never interleave in one temp file;
    the rename is atomic, the last complete write wins (0.1.6, review F10)."""
    import tempfile
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix="." + os.path.basename(path) + ".", suffix=".tmp")
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=1, default=str)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    try:                                   # make the rename itself durable
        dfd = os.open(os.path.dirname(path), os.O_RDONLY)
        os.fsync(dfd)
        os.close(dfd)
    except OSError:
        pass


class FileLock:
    def __init__(self, path, timeout=None):
        self.path, self.timeout, self.fd = path, timeout, None

    def __enter__(self):
        self.fd = os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600)
        t0 = time.monotonic()
        while True:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_EX | (fcntl.LOCK_NB if self.timeout is not None else 0))
                return self
            except BlockingIOError:
                if time.monotonic() - t0 > self.timeout:
                    os.close(self.fd)
                    self.fd = None
                    raise TimeoutError(self.path)
                time.sleep(0.2)

    def __exit__(self, *exc):
        if self.fd is not None:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            os.close(self.fd)
            self.fd = None


# ------------------------------------------------------------------ versions / capability

def opnsense_version():
    if os.path.exists(LAB_MODE) and lab_faults().get("pretend_version"):      # LAB: an untested version (Beta 1.6)
        return str(lab_faults()["pretend_version"])
    r = sh("/usr/local/sbin/opnsense-version", "-v")
    return r.stdout.strip()


KERNEL = "/boot/kernel/kernel"
FBSD_CACHE = os.path.join(RUNDIR, "freebsd-version.json")


def freebsd_version():
    """`freebsd-version -k` reads the installed kernel file (~170 ms on a small VM); the answer can only change when
    that file does, so it is remembered for exactly this file (inode, size, mtime)."""
    try:
        st = os.stat(KERNEL)
        sig = [st.st_ino, st.st_size, st.st_mtime_ns]
    except OSError:
        sig = None
    if sig:
        try:
            with open(FBSD_CACHE) as f:
                c = json.load(f)
            if c.get("kernel") == sig and c.get("version"):
                return c["version"]
        except (OSError, ValueError, AttributeError):
            pass
    ver = sh("/bin/freebsd-version", "-k").stdout.strip()
    if sig and ver:
        try:
            write_json_atomic(FBSD_CACHE, {"kernel": sig, "version": ver})
        except OSError:
            pass
    return ver


# 0.1.46: a self-test can admit a later patch release of the tested series, nothing else. Older 26.7 releases use
# another pending-interfaces format, older series another kernel, a new series (27.1) a rewritten filter.
SELFTEST_SERIES, SELFTEST_FLOOR = "26.7", 9
SELFTEST_TYPES = ("rule",)


def selftest_admissible(ver):
    """None, or why no self-test can admit this version."""
    m = re.fullmatch(r"(\d+\.\d+)(?:\.(\d+))?(?:_\d+|p\d+)?", ver or "")
    if not m or m.group(1) != SELFTEST_SERIES or int(m.group(2) or 0) < SELFTEST_FLOOR:
        return (f"OPNsense {ver or '?'} is not a tested version and a self-test cannot admit it: Guarded Change needs "
                f"{SELFTEST_SERIES}.{SELFTEST_FLOOR} or a later {SELFTEST_SERIES} release "
                f"(tested: {', '.join(SUPPORTED_OPNSENSE)})")
    return None


# 0.1.50: the plugin was renamed before its first release. An earlier pre-release package keeps its own journals, locks
# and dead-men under other paths, and two guards on one firewall do not see each other's open operations. Found by the
# file names every build of the guard uses (the scripts of an installed package, the runtime guard of an open operation).
OTHER_GUARD_GLOBS = ("/usr/local/opnsense/scripts/*/sc_guard.py", "/usr/local/etc/cron.d/*-open-op")


def other_guard():
    """None, or why another rollback guard on this firewall stands in the way."""
    found = sorted(f for pattern in OTHER_GUARD_GLOBS for f in glob.glob(pattern) if f != RT_CRON)
    if not found:
        return None
    return (f"an earlier pre-release of this plugin is still installed or still guards an open operation ({found[0]}): "
            "end its open operations and remove its package first")


def capability():
    """What OPNexus checks before anything else. `supported` is False for every version this alpha was not tested on."""
    reasons = []
    ver = opnsense_version()
    fbsd = freebsd_version()
    support = "tested" if ver in SUPPORTED_OPNSENSE else None
    if support is None:
        import gc_selftest                                   # late: imports gc_types, which imports this module
        if selftest_admissible(ver):
            reasons.append(selftest_admissible(ver))
        elif gc_selftest.valid_for(ver, fbsd):
            support = "selftest"                             # 0.1.18 (Beta 1.6): this exact version passed the self-test
        else:                                                # (0.1.46: patch releases of the tested series only)
            reasons.append(f"OPNsense {ver or '?'} is not a tested version (tested: {', '.join(SUPPORTED_OPNSENSE)}); "
                           f"a self-test can admit it")
    if not fbsd.startswith(SUPPORTED_FREEBSD_PREFIX):
        reasons.append(f"FreeBSD kernel {fbsd or '?'} is not {SUPPORTED_FREEBSD_PREFIX}")
    for path, what in ((PHP, "php"), (PYTHON, "python3"), ("/boot/kernel/ipdivert.ko", "ipdivert.ko"),
                       ("/usr/sbin/jail", "jail(8)"), ("/sbin/pfctl", "pfctl")):
        if not os.path.exists(path):
            reasons.append(f"{what} missing ({path})")
    guard = guard_readiness_static()
    reasons += [f"guard: {r}" for r in guard["problems"]]
    if other_guard():
        reasons.append(other_guard())
    st = None
    try:
        import gc_selftest
        r = gc_selftest.stored()
        st = {k: r.get(k) for k in ("opnsense_version", "passed", "t", "forms", "forms_ok", "plugin_version")} if r else None
    except Exception:  # noqa: BLE001
        st = None
    types = _change_types()
    if support == "selftest":
        # 0.1.46 (review M9): the self-test proves only that this version's `pfctl -sr` is understood. The other change
        # types depend on PHP internals it does not exercise - they stay closed until the version is tested.
        types = {k: v for k, v in types.items() if k in SELFTEST_TYPES}
    return {"plugin_version": PLUGIN_VERSION, "api_version": API_VERSION, "opnsense_version": ver,
            "freebsd_version": fbsd, "tested_versions": list(SUPPORTED_OPNSENSE), "supported": not reasons,
            "support": support if not reasons else None, "selftest": st,
            "reasons": reasons, "guard": guard, "lab_mode": os.path.exists(LAB_MODE),
            "management_probe": True,                    # 0.1.23 (Beta 2.4): action mgmtprobe, management-path ops
            "levels": ["full", "basic"],                 # 0.1.49: protection levels of arm/preflight
            # 0.1.38: the scope says what this version really does (OPNexus checks a request against it before starting)
            "scope": {"family": ["inet", "inet6"],                # 0.1.35 (B5.8): IPv6 test client and probes (beta)
                      "change_ops": ["add", "set", "delete", "apply"], "objects_per_operation": 6,   # 0.1.26: change sets
                      "change_types": types,                     # 0.1.13: {type: {"ops": [...], "version": n}}
                      "probe_kinds": ["dns_udp", "dns_tcp", "tcp", "icmp", "udp"],              # 0.1.28 (B5.7)
                      "rule_directions": ["in", "out", "any"], "rule_floating": True,          # 0.1.41
                      "ipv6_types": ["rule", "route", "gateway"],                               # 0.1.42
                      "ha_config_sync": "hold"}}                 # 0.1.30: the sync target is held during the window


def _change_types():
    import gc_types                                       # late: gc_types imports this module
    return gc_types.catalogue()


def guard_readiness_static():
    """Files and services the rollback guard depends on (independent of an operation)."""
    problems = []
    if not os.path.exists(CRON_FILE):
        problems.append(f"cron file {CRON_FILE} missing")
    for h in (HOOK_EARLY, HOOK_START):
        if not os.access(h, os.X_OK):
            problems.append(f"boot hook {h} missing or not executable")
    disk = disk_status()
    problems += disk["problems"]
    cron_running = sh("/bin/pgrep", "-x", "cron").returncode == 0
    if not cron_running:
        problems.append("cron daemon not running (sweeper would never fire)")
    try:
        ensure_dirs()
        probe = os.path.join(JDIR, f".write-test-{os.getpid()}-{os.urandom(4).hex()}")   # unique (review F18)
        write_json_atomic(probe, {"t": now()})
        os.remove(probe)
        jdir_ok = True
    except OSError as e:
        jdir_ok = False
        problems.append(f"journal directory not writable: {e}")
    return {"cron_file": os.path.exists(CRON_FILE), "cron_running": cron_running,
            "hook_early": os.access(HOOK_EARLY, os.X_OK), "hook_start": os.access(HOOK_START, os.X_OK),
            "journal_dir_writable": jdir_ok, "disk": disk["paths"], "problems": problems}


# ------------------------------------------------------------------ fingerprints

# pf tables that change by themselves and say nothing about the configuration under test
DYNAMIC_TABLES = {"sshlockout", "virusprot", "bogons", "bogonsv6", "__automatic_", "webConfiguratorlockout"}


# 0.1.46 (review M11): alias types whose pf table changes by itself say nothing about the change under test
SELF_CHANGING_ALIASES = {"url", "urltable", "urljson", "geoip", "asn", "dynipv6host", "external", "mac",
                         "authgroup", "internal"}


def _literal(entry):
    """An alias entry that always means the same addresses: IP, network or address range (optionally negated)."""
    import ipaddress
    try:
        for part in entry.lstrip("!").split("-", 1):
            ipaddress.ip_network(part.strip(), strict=False)
        return True
    except ValueError:
        return False


def static_tables():
    """Names of the pf tables whose content only changes when the configuration changes: host/network aliases of
    literal addresses, also nested. None: the aliases cannot be read - then every table counts (fail-closed)."""
    import xml.etree.ElementTree as ET
    try:
        root = ET.parse(CONFIG_XML).getroot()
    except (OSError, ET.ParseError):
        return None
    aliases = {}
    for a in root.iter("alias"):
        name, typ = a.findtext("name"), a.findtext("type")
        if name and typ:
            aliases[name] = (typ, (a.findtext("content") or "").split())

    def static(name, seen):
        typ, content = aliases[name]
        if typ in SELF_CHANGING_ALIASES:
            return False
        for e in content:
            e = e.strip()
            ref = e.lstrip("!")
            if ref in aliases:
                if ref not in seen and not static(ref, seen | {ref}):
                    return False
            elif typ != "port" and not _literal(e):    # a host name: resolved again and again
                return False
        return True
    return {n for n in aliases if static(n, {n})}


def table_digests():
    """{table: digest of its sorted content} of the tables that count for the fingerprint."""
    static = static_tables()
    out = {}
    for t in sorted(sh("/sbin/pfctl", "-sT").stdout.split()):
        if t in DYNAMIC_TABLES or t.startswith("__") or (static is not None and t not in static):
            continue
        content = "\n".join(sorted(sh("/sbin/pfctl", "-t", t, "-T", "show").stdout.split()))
        out[t] = hashlib.sha256(content.encode()).hexdigest()
    return out


def ruleset_fingerprint(tables=None):
    """Hash of what decides a test result at this moment: loaded filter + NAT rules and the static alias tables.
    Any change (ours, foreign, alias content) changes it; counters and self-changing tables do not."""
    rules = sh("/sbin/pfctl", "-P", "-sr").stdout
    nat = sh("/sbin/pfctl", "-sn").stdout
    tables = table_digests() if tables is None else tables
    h = hashlib.sha256()
    h.update(rules.encode() + b"\0" + nat.encode() + b"\0")
    for name, digest in sorted(tables.items()):
        h.update(name.encode() + b"\0" + digest.encode() + b"\1")
    return h.hexdigest()


def config_section_digest(xml, tags):
    h = hashlib.sha256()
    for t in tags:
        m = re.search(rf"<{t}(\s[^>]*)?>(.*?)</{t}>", xml, re.S)
        h.update((t + "=" + (m.group(2) if m else "")).encode() + b"\0")
    return h.hexdigest()
