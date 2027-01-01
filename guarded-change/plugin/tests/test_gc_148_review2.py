"""0.1.47: the findings of the second 1.48 review (N1 to N6, N8). Each test states what must happen and fails on d5557d8e
(0.1.46). N7 is in the backend (backend/tests/test_guarded_change_pacing.py)."""
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

from test_gc_148_fixes import OP, OP2, TARGET, Fake, env, full_disk, journal  # noqa: E402,F401
import gc_common as C  # noqa: E402
import gc_guard as G  # noqa: E402
import gc_hasync as HS  # noqa: E402
import gc_probe as P  # noqa: E402
import gc_types as T  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src")
MIB = 1024 * 1024


def done(*a, **k):
    return subprocess.CompletedProcess(a, 0, "", "")


# ------------------------------------------------------------------ N1: full disk and reboot

def _full_until_ballast_is_gone(monkeypatch):
    real = C.write_json_atomic
    monkeypatch.setattr(C, "write_json_atomic",
                        lambda *a, **k: full_disk() if os.path.exists(C.BALLAST) else real(*a, **k))
    monkeypatch.setattr(C, "commit_frees", lambda: None)
    monkeypatch.setattr(C, "sh", done)


def test_n1_the_early_boot_hook_rolls_back_on_a_full_disk(env, monkeypatch):
    journal(deadline_ts=C.now() + 100)
    open(C.BALLAST, "wb").write(b"x" * 8192)
    env.free = 20 * MIB
    _full_until_ballast_is_gone(monkeypatch)
    G.cmd_recover("early")
    d = G.read(OP)
    assert Fake.calls == [True] and d["state"] == "rolled_back"
    assert [e["event"] for e in d["events"]][0] == "early_boot_hook", "the event is kept, after the room was made"
    assert "early_hook_error" not in env.alerts


def test_n1_volatile_directories_that_cannot_be_created_stop_nothing(env, monkeypatch):
    journal(deadline_ts=C.now() + 100)
    monkeypatch.setattr(C, "sh", done)
    monkeypatch.setattr(C, "RUNDIR", os.path.join(env.dir, "gone", "run"))
    real = os.makedirs

    def makedirs(path, *a, **k):
        if "gone" in str(path):
            full_disk()
        return real(path, *a, **k)
    monkeypatch.setattr(os, "makedirs", makedirs)
    G.cmd_recover("early")
    assert Fake.calls == [True]


def test_n1_a_failing_boot_verification_does_not_skip_the_open_operations(env, monkeypatch):
    journal(state="rolled_back", pf_verification_pending=True)
    journal(op=OP2, deadline_ts=C.now() + 100)
    monkeypatch.setattr(C, "sh", done)

    def boom(self, d):
        full_disk()
    monkeypatch.setattr(Fake, "verify_after_boot", boom, raising=False)
    G.cmd_recover("start")
    assert G.read(OP2)["state"] == "rolled_back"


def test_n1_the_alarm_of_a_failed_boot_verification_survives_a_full_disk(env, monkeypatch):
    journal(state="rolled_back", pf_verification_pending=True)
    monkeypatch.setattr(Fake, "verify_after_boot", lambda self, d: (False, True), raising=False)
    monkeypatch.setattr(C, "write_json_atomic", full_disk)
    G.verify_pf_after_boot(G.read(OP), "start")
    assert "ROLLBACK_VERIFICATION_FAILED_AFTER_BOOT" in env.alerts
    assert G.read(OP)["pf_verification_pending"], "not saved: the sweep verifies again"


def _run_hook(tmp_path, text):
    """The hook with its log at a place that cannot be written and a fake python that leaves a mark."""
    mark, fake = tmp_path / "ran", tmp_path / "python3"
    fake.write_text(f"#!/bin/sh\necho \"$@\" > {mark}\n")
    fake.chmod(0o755)
    logdir = tmp_path / "log"
    (logdir / "boot.log").mkdir(parents=True)              # opening it for writing fails, like on a full disk
    guard = tmp_path / "gc_guard.py"
    guard.write_text("")
    text = text.replace("/usr/local/bin/python3", str(fake)).replace(C.PYTHON, str(fake))
    text = text.replace("/var/log/guardedchange", str(logdir))
    text = "\n".join(f"G={guard}" if x.startswith("G=") else x for x in text.splitlines())
    subprocess.run(["sh", "-c", text], capture_output=True, timeout=10)
    return mark.exists()


@pytest.mark.parametrize("hook", ["early/50-guardedchange", "start/99-guardedchange"])
def test_n1_the_package_hooks_run_without_a_writable_log(hook, tmp_path):
    assert _run_hook(tmp_path, open(os.path.join(SRC, "etc/rc.syshook.d", hook)).read())


def test_n1_the_runtime_hooks_run_without_a_writable_log(env, tmp_path, monkeypatch):
    written = {}
    monkeypatch.setattr(G, "_write_text", lambda path, text, mode: written.__setitem__(path, text))
    G.runtime_install()
    for n, path in enumerate((C.RT_EARLY, C.RT_START)):
        (tmp_path / str(n)).mkdir()
        assert _run_hook(tmp_path / str(n), written[path])


# ------------------------------------------------------------------ N2: a capture that ended early is no evidence

RULE = "0f6b0d5e-8a4c-4f0e-9a51-3b8a3e8a5a99"


def _run_block_probe(tmp_path, monkeypatch, egress_tail="exec sleep 30", read_rc=0, rundir_free=None, lan=""):
    """A full probe run of a block proof with fake tcpdump, test client and pf. `egress_tail` = what the egress capture
    does after it said it listens."""
    monkeypatch.setattr(P, "JOBS", str(tmp_path / "jobs"))
    monkeypatch.setattr(C, "RUNDIR", str(tmp_path))
    os.makedirs(tmp_path / "jobs")
    monkeypatch.setattr(C, "disk_short_for_write", lambda: None)
    monkeypatch.setattr(C, "free_bytes", lambda p: rundir_free if rundir_free is not None else 10 ** 10)
    monkeypatch.setattr(C, "log", lambda *a, **k: None)
    monkeypatch.setattr(C, "ruleset_fingerprint", lambda: "f")
    monkeypatch.setattr(P, "local_addresses", lambda: {"10.0.0.1"})
    monkeypatch.setattr(P.gc_preflight, "run",
                        lambda *a: {"supported": True, "ruleset_fingerprint": "f", "iface_cidr": "10.0.0.1/24"})
    monkeypatch.setattr(P, "capture_ifaces", lambda i: ["wan"])
    monkeypatch.setattr(P, "verify_cleanup", lambda *a: {"ok": True, "left": []})
    snap = iter([0, 0, 0, 1])
    monkeypatch.setattr(P, "rules_snapshot",
                        lambda: {5: {"label": RULE, "action": "block", "text": "block in", "packets": next(snap)}})
    monkeypatch.setattr(P, "states_for",
                        lambda ip, sp: [{"arrow": "<-", "if": "all"}] if sp == 1111 else [])
    monkeypatch.setattr(P, "run_client", lambda run, tip, p: {
        "src": tip, "sport": 1111 if p["id"] == "ctl" else 2222,
        "result": "answered" if p["id"] == "ctl" else "timeout"})
    real_popen = subprocess.Popen

    class Sub:                                           # only gc_probe sees the replacement
        def __getattr__(self, n):
            return getattr(subprocess, n)

        def Popen(self, cmd, **k):
            if "tcpdump" in cmd[0]:
                f = cmd[cmd.index("-w") + 1]
                tail = egress_tail if "egress" in f else "exec sleep 30"
                script = (f"trap 'exit 0' INT; echo 'listening on x' >&2; : > {f}; "
                          + (tail if tail != "exec sleep 30" else "sleep 30 & wait"))
                return real_popen(["sh", "-c", script], stdout=k["stdout"], stderr=k["stderr"],
                                  preexec_fn=_default_sigint)
            with open(cmd[-1], "w") as fh:
                fh.write('{"sport":2222,"dir":"out_of_jail"}\n')
            return real_popen(["sh", "-c", "echo READY; exec sleep 30"], stdout=subprocess.PIPE, text=True)
    monkeypatch.setattr(P, "subprocess", Sub())
    def sh(*a, **k):                                     # `lan`: what reading the LAN capture shows
        out = lan if "-r" in a and a[-1].endswith("lan.pcap") else "\tether bc:24:11:a0:44:d1\n" if "ifconfig" in a[0] else ""
        return subprocess.CompletedProcess(a, read_rc if "-r" in a else 0, out, "truncated dump file")
    monkeypatch.setattr(C, "sh", sh)
    return P.run_probes({"iface": "lan", "test_ip": "10.0.0.9", "job_id": "abcabcabcabc", "phase": "post", "probes": [
        {"id": "ctl", "kind": "tcp", "dst": "10.0.0.1", "port": 443, "expect": "answered"},
        {"id": "blk", "kind": "tcp", "dst": "192.0.2.9", "port": 80, "expect": "blocked", "expect_rule": RULE}]})


def _default_sigint():
    import signal
    signal.signal(signal.SIGINT, signal.SIG_DFL)


def test_n2_the_control_run_with_complete_captures_passes(tmp_path, monkeypatch):
    r = _run_block_probe(tmp_path, monkeypatch)
    assert r["overall"] == "passed", r


@pytest.mark.parametrize("name,kw,says", [
    ("limit", {"egress_tail": "exit 0"}, "limit of"),
    ("crash", {"egress_tail": "echo 'write error' >&2; exit 1"}, "write error"),
    ("status", {"egress_tail": "trap 'exit 3' INT; sleep 30 & wait"}, "status 3"),
    ("drops", {"egress_tail": "trap 'echo \"57 packets dropped by kernel\" >&2; exit 0' INT; sleep 30 & wait"},
     "57 packets dropped"),
    ("unreadable", {"read_rc": 1}, "cannot be read"),
    ("no_room", {"rundir_free": 1000}, "no room"),
])
def test_n2_an_incomplete_capture_is_no_evidence(name, kw, says, tmp_path, monkeypatch):
    r = _run_block_probe(tmp_path, monkeypatch, **kw)
    assert r["overall"] == "inconclusive", r
    assert says in r["reason"], r["reason"]


def test_n2_a_busy_destination_has_room():
    assert P.packet_limit(3) >= 10000 and P.packet_limit(30) >= 1500
    assert 30 * P.packet_limit(30, free=40 * MIB) * (P.SNAPLEN + 16) <= 10 * MIB or P.packet_limit(30, 40 * MIB) == 200


# ------------------------------------------------------------------ N3: the pid file that is not there yet

@pytest.mark.parametrize("late", ["a", "b"])
def test_n3_the_ready_signal_waits_for_the_pid_files(late, tmp_path, monkeypatch):
    monkeypatch.setattr(C, "RUNDIR", str(tmp_path))
    other = "b" if late == "a" else "a"
    script = (f"echo $$ > {G.pidfile(OP, other)}; " + (f"echo 1 > {G.readyfile(OP)}; " if late == "b" else "")
              + f"sleep 0.3; echo $$ > {G.pidfile(OP, late)}; echo 1 > {G.readyfile(OP)}; sleep 3; : {OP}")
    p = subprocess.Popen(["sh", "-c", script])
    try:
        assert G.deadman_ready(OP)
        assert os.path.exists(G.pidfile(OP, "a")) and os.path.exists(G.pidfile(OP, "b"))
    finally:
        p.kill()
        p.wait()


def test_n3_a_process_that_is_gone_ends_the_wait_at_once(tmp_path, monkeypatch):
    monkeypatch.setattr(C, "RUNDIR", str(tmp_path))
    p = subprocess.Popen(["true"])
    p.wait()
    open(G.pidfile(OP, "a"), "w").write(str(p.pid))
    t0 = time.monotonic()
    assert not G.deadman_ready(OP) and time.monotonic() - t0 < 1


# ------------------------------------------------------------------ N4: a full RAM disk /tmp

def test_n4_a_nearly_full_tmp_does_not_block_the_rollback(env, monkeypatch):
    journal()
    monkeypatch.setattr(C, "free_bytes", lambda p: 10 * MIB if p == "/tmp" else 100 * 1024 * MIB)
    G.do_expire(OP, "t")
    assert Fake.calls and G.read(OP)["state"] == "rolled_back"


def _ram_tmp(env, monkeypatch):
    """/tmp as its own, completely full file system: only our reserve file, once removed, leaves room."""
    tmp = os.path.join(env.dir, "tmpfs")
    os.makedirs(tmp)
    for name, value in (("TMPDIR", tmp), ("TMP_RESERVE", os.path.join(tmp, "guardedchange.reserve")),
                        ("RULES_DEBUG", os.path.join(tmp, "rules.debug")),
                        ("RULES_INTERNAL", os.path.join(tmp, "rules_internal.json"))):
        monkeypatch.setattr(C, name, value, raising=False)
    monkeypatch.setattr(C, "tmp_is_separate", lambda: True, raising=False)
    monkeypatch.setattr(C, "commit_frees", lambda: None)
    state = {"other": 0}                                   # bytes free in /tmp beside our reserve

    def free(path):
        if path != tmp:
            return 100 * 1024 * MIB
        res = getattr(C, "TMP_RESERVE", "")
        return state["other"] - (os.path.getsize(res) if os.path.exists(res) else 0)
    monkeypatch.setattr(C, "free_bytes", free)
    return tmp, state


def test_n4_a_completely_full_ram_disk_tmp_is_covered_by_the_reserve(env, monkeypatch):
    tmp, state = _ram_tmp(env, monkeypatch)
    open(os.path.join(tmp, "rules.debug"), "w").write("x" * 20000)
    state["other"] = 64 * MIB
    assert C.ensure_ballast() and C.tmp_reserve_ok() and os.path.getsize(C.TMP_RESERVE) >= C.tmp_floor()
    state["other"] = os.path.getsize(C.TMP_RESERVE)        # somebody else filled the rest: 0 bytes free
    assert C.free_bytes(tmp) == 0 and C.disk_short_for_write()
    journal()
    G.do_expire(OP, "dead-man")
    assert Fake.calls and G.read(OP)["state"] == "rolled_back"
    assert not os.path.exists(C.TMP_RESERVE)


def test_n4_a_planted_link_in_tmp_is_never_followed(env, monkeypatch):
    tmp, state = _ram_tmp(env, monkeypatch)
    state["other"] = 64 * MIB
    victim = os.path.join(env.dir, "victim")
    open(victim, "w").write("keep")
    os.symlink(victim, C.TMP_RESERVE)
    assert C.tmp_reserve_size() == 0
    assert C.ensure_tmp_reserve()
    assert open(victim).read() == "keep" and not os.path.islink(C.TMP_RESERVE)
    os.remove(C.TMP_RESERVE)
    os.symlink(victim, C.TMP_RESERVE)
    C.remove_ballast()
    assert os.path.exists(victim) and not os.path.lexists(C.TMP_RESERVE)


def test_n4_no_operation_is_armed_without_the_tmp_reserve(env, monkeypatch):
    tmp, state = _ram_tmp(env, monkeypatch)
    state["other"] = 1 * MIB
    assert not C.ensure_ballast() and not C.tmp_reserve_ok()


# ------------------------------------------------------------------ N5: unreadable journal and held HA sync

def _held(env, monkeypatch, **kv):
    monkeypatch.setattr(T, "TYPES", {"fake_148": T.TYPES["fake_148"]})
    monkeypatch.setattr(T, "load", lambda: T.TYPES)
    monkeypatch.setattr(Fake, "firewall_check", lambda self, ds, alerting: {}, raising=False)
    released = []
    monkeypatch.setattr(HS, "release", lambda d: released.append(d["op_id"]) or d.__setitem__("sync_hold_active", False)
                        or True)
    journal(sync_hold={"held": True, "target": TARGET}, sync_hold_active=True, **kv)
    open(os.path.join(C.OPS, OP2 + ".json"), "w").write("{broken")
    return released


def test_n5_quarantine_is_possible_and_gives_the_sync_back(env, monkeypatch):
    released = _held(env, monkeypatch, state="confirmed")
    G.cmd_sweep()
    assert G.read(OP)["sync_hold_active"], "blocked by the unreadable journal"
    res = G.cmd_quarantine(OP2, "n")
    assert released == [OP] and not G.read(OP)["sync_hold_active"] and res["ha_sync_still_held"] == []


def test_n5_quarantine_never_releases_the_target_of_an_unresolved_operation(env, monkeypatch):
    released = _held(env, monkeypatch, state="conflict")
    res = G.cmd_quarantine(OP2, "n")
    assert released == [] and G.read(OP)["sync_hold_active"] and res["ha_sync_still_held"] == [OP]


def test_n5_quarantine_still_refuses_an_open_operation(env, monkeypatch):
    released = _held(env, monkeypatch, state="applied")
    with pytest.raises(T.Refused):
        G.cmd_quarantine(OP2, "n")
    assert released == []


# ------------------------------------------------------------------ N6: the ballast behind a foreign lock

def test_n6_the_ballast_is_not_rewritten_behind_a_foreign_lock(env, monkeypatch):
    journal()
    env.free = 150 * MIB
    monkeypatch.setattr(C, "BALLAST_RELEASE_BELOW", 256 * MIB)
    n = {"sync": 0, "made": 0}
    monkeypatch.setattr(C, "commit_frees", lambda: n.__setitem__("sync", n["sync"] + 1))
    monkeypatch.setattr(C, "free_bytes", lambda p: env.free)
    C.ensure_ballast()
    inode = os.stat(C.BALLAST).st_ino
    real = C.ensure_ballast

    def made():
        before = C.ballast_size()
        r = real()
        n["made"] += before == 0 and C.ballast_size() > 0
        return r
    monkeypatch.setattr(C, "ensure_ballast", made)
    monkeypatch.setattr(G, "config_lock_free", lambda: False)
    monkeypatch.setattr(G, "config_openers", lambda: [])
    for _ in range(12):
        G.do_expire(OP, "t")
        env.clock += 5
    assert n == {"sync": 0, "made": 0} and os.stat(C.BALLAST).st_ino == inode
    monkeypatch.setattr(G, "config_lock_free", lambda: True)          # the lock is free: the room is given, once
    G.do_expire(OP, "t")
    assert G.read(OP)["state"] == "rolled_back" and n["sync"] >= 1


# ------------------------------------------------------------------ N8: only the pool of /conf, never wait for ever

def _commit(monkeypatch, mounts):
    cmds = []
    monkeypatch.setattr(C, "CONFIG_XML", "/conf/config.xml")
    monkeypatch.setattr(C, "sh", lambda *cmd, **k: cmds.append(list(cmd)) or subprocess.CompletedProcess(
        cmd, 0, mounts if cmd[0] == "/sbin/mount" else "", ""))
    monkeypatch.setattr(C.os, "sync", lambda: cmds.append(["os.sync"]))

    class Proc:
        def __init__(self, cmd, **k):
            cmds.append(list(cmd))

        def wait(self, timeout=None):
            return 0
    monkeypatch.setattr(C.subprocess, "Popen", Proc)
    C.commit_frees()
    return [c for c in cmds if c[0] != "/sbin/mount"]


def test_n8_only_the_pool_that_holds_conf_is_synced(monkeypatch):
    mounts = "tank\t/mnt/usb\tzfs rw 0 0\nzroot/ROOT/default\t/\tzfs rw 0 0\ndevfs /dev devfs rw 0 0\n"
    assert _commit(monkeypatch, mounts) == [["/sbin/zpool", "sync", "zroot"]]


def test_n8_a_conf_of_its_own_pool_wins_over_the_root(monkeypatch):
    mounts = "zroot/ROOT/default\t/\tzfs rw 0 0\nsafe/conf\t/conf\tzfs rw 0 0\n"
    assert _commit(monkeypatch, mounts) == [["/sbin/zpool", "sync", "safe"]]


def test_n8_without_zfs_no_zpool_command_runs(monkeypatch):
    assert _commit(monkeypatch, "/dev/gpt/rootfs\t/\tufs rw 1 1\n") == [["/bin/sync"]]


def test_n8_a_sync_that_hangs_in_the_kernel_is_abandoned(monkeypatch):
    waits, killed = [], []

    class Stuck:
        def __init__(self, cmd, **k):
            pass

        def wait(self, timeout=None):
            waits.append(timeout)
            assert timeout is not None, "waited without a limit for a process that cannot die"
            raise subprocess.TimeoutExpired("zpool", timeout)

        def kill(self):
            killed.append(1)

        def communicate(self, *a, timeout=None):
            return self.wait(timeout)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.wait()

        def poll(self):
            return None
    monkeypatch.setattr(C.subprocess, "Popen", Stuck)
    monkeypatch.setattr(C.os, "sync", lambda: None)
    monkeypatch.setattr(C, "log", lambda *a, **k: None)
    monkeypatch.setattr(C, "filesystem_of", lambda p: ("zfs", "zroot/ROOT/default"), raising=False)
    C.commit_frees()
    assert len(waits) == 1 and killed == [1]
