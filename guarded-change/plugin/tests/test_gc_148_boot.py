"""0.1.48: hardening after the boot hang analysis - the stop hooks give the reserve back on a short disk, the PHP helpers
do not depend on php.ini, no call waits without a limit, the early boot hook has a time budget, and a single "busy"
answer of the firmware check is asked again. Each test fails on 07ccb4c8 (0.1.47) unless it says it is a control."""
import json
import os
import stat
import subprocess
import sys
import time
import types

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

from test_gc_148_fixes import OP, TARGET, Fake, env, journal  # noqa: E402,F401
import gc_common as C  # noqa: E402
import gc_guard as G  # noqa: E402
import gc_types as T  # noqa: E402

PLUGIN = os.path.join(os.path.dirname(__file__), "..")
SRC = os.path.join(PLUGIN, "src")
SCRIPTS = os.path.join(SRC, "opnsense", "scripts", "guardedchange")
PACKAGE_STOP = os.path.join(SRC, "etc", "rc.syshook.d", "stop", "01-guardedchange")
MIB = 1024 * 1024
INCLUDE = ("include_path=/usr/local/etc/inc:/usr/local/www:/usr/local/opnsense/mvc:/usr/local/opnsense/contrib:"
           "/usr/local/share/pear:/usr/local/share")


@pytest.fixture(autouse=True)
def no_budget_left_over():
    yield
    if hasattr(C, "set_budget"):
        C.set_budget(None)


# ------------------------------------------------------------------ fix 1: the stop hooks

@pytest.fixture
def reserve(env, monkeypatch):
    """A ballast, a /tmp reserve and neighbours that must never be touched."""
    monkeypatch.setattr(C, "TMP_RESERVE", os.path.join(env.dir, "tmp.reserve"))
    synced = []
    monkeypatch.setattr(C, "commit_frees", lambda wait_s=None: synced.append(wait_s))
    open(C.BALLAST, "wb").write(b"x" * 8192)
    open(C.TMP_RESERVE, "wb").write(b"y" * 4096)
    journal(deadline_ts=C.now() + 100)
    for name in ("config.xml.bak", "ballast.old"):
        open(os.path.join(env.dir, name), "w").write("keep")
    env.synced = synced
    return env


def tree(root):
    return sorted(os.path.relpath(os.path.join(d, f), root) for d, _, files in os.walk(root) for f in files)


def test_stop_gives_back_only_the_two_reserves_on_a_short_disk(reserve):
    reserve.free = 100 * MIB
    before = tree(reserve.dir)
    assert C.release_at_shutdown() is True
    assert tree(reserve.dir) == [x for x in before if x not in ("ballast", "tmp.reserve")]
    assert reserve.synced == [C.STOP_SYNC_WAIT]


def test_stop_keeps_the_reserve_while_there_is_room(reserve):
    reserve.free = 400 * MIB
    before = tree(reserve.dir)
    assert C.release_at_shutdown() is False
    assert tree(reserve.dir) == before and not reserve.synced


def test_stop_threshold_of_the_lab_replaces_the_limit(reserve, monkeypatch):
    monkeypatch.setattr(C, "lab_faults", lambda: {"stop_release_below_mb": 1_000_000})
    assert C.release_at_shutdown() is True and not os.path.exists(C.BALLAST)


def test_stop_never_removes_something_else_at_the_tmp_reserve_path(reserve):
    reserve.free = 100 * MIB
    target = os.path.join(reserve.dir, "victim")
    open(target, "w").write("keep")
    os.remove(C.TMP_RESERVE)
    os.symlink(target, C.TMP_RESERVE)
    assert C.release_at_shutdown() is True and not os.path.exists(C.BALLAST)
    assert os.path.islink(C.TMP_RESERVE) and open(target).read() == "keep"


def test_stop_without_a_reserve_does_not_even_look_at_the_disk(env, monkeypatch):
    monkeypatch.setattr(C, "TMP_RESERVE", os.path.join(env.dir, "tmp.reserve"))
    monkeypatch.setattr(C, "free_bytes", lambda p: pytest.fail("looked at the disk"))
    assert C.release_at_shutdown() is False


def hook_text(python, script):
    text = open(PACKAGE_STOP).read().replace("/usr/local/bin/python3", python)
    return "\n".join(f"S={script}" if x.startswith("S=") else x for x in text.splitlines()) + "\n"


def run_hook(text):
    """With pipes on stdout/stderr: a child that kept them would hold this call (as it would hold configd at a reboot)."""
    t0 = time.monotonic()
    r = subprocess.run(["sh", "-c", text], capture_output=True, timeout=60)
    return r.returncode, time.monotonic() - t0


def runtime_hook(env, python, monkeypatch):
    monkeypatch.setattr(G, "STOP_RUN_SH", G.STOP_RUN_SH.replace("/usr/local/bin/python3", python))
    G.runtime_install()
    return open(C.RT_STOP).read()


def fake_python(tmp_path, body):
    path = tmp_path / "python3"
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)
    return str(path)


@pytest.mark.parametrize("which", ["package", "runtime"])
def test_stop_hook_runs_the_release_and_ends(which, env, tmp_path, monkeypatch):
    mark = tmp_path / "ran"
    python = fake_python(tmp_path, f'echo "$@" > {mark}\n')
    if which == "package":
        script = tmp_path / "gc_stop.py"
        script.write_text("")
        text = hook_text(python, script)
    else:
        text = runtime_hook(env, python, monkeypatch)
    rc, took = run_hook(text)
    assert rc == 0 and took < 5, "the finished child must be noticed at once, not after the 15 s"
    assert mark.read_text().strip().endswith("gc_stop.py")


@pytest.mark.parametrize("which", ["package", "runtime"])
def test_stop_hook_leaves_a_hanging_release_behind_after_15_seconds(which, env, tmp_path, monkeypatch):
    python = fake_python(tmp_path, "exec sleep 45\n")
    if which == "package":
        script = tmp_path / "gc_stop.py"
        script.write_text("")
        text = hook_text(python, script)
    else:
        text = runtime_hook(env, python, monkeypatch)
    rc, took = run_hook(text)
    assert rc == 0 and 12 < took < 30, took


def test_stop_hook_and_script_together_delete_the_reserves(tmp_path):
    """The hook, the real gc_stop.py and the real release, on scratch paths."""
    ballast, keep = tmp_path / "ballast", tmp_path / "config.xml"
    ballast.write_bytes(b"x" * 8192)
    keep.write_text("<opnsense/>")
    driver = tmp_path / "driver.py"
    driver.write_text(
        "import runpy, sys\n"
        f"sys.path.insert(0, {SCRIPTS!r})\n"
        "sys.dont_write_bytecode = True\n"
        "import gc_common as C\n"
        f"d = {str(tmp_path)!r}\n"
        "C.JDIR, C.LOGDIR, C.RUNDIR, C.TMPDIR = d, d + '/log', d + '/run', d\n"
        "C.LOGFILE, C.BALLAST, C.CONFIG_XML = d + '/log/guardedchange.log', d + '/ballast', d + '/config.xml'\n"
        "C.TMP_RESERVE, C.LAB_MODE = d + '/tmp.reserve', d + '/LAB_MODE'\n"
        "C.BALLAST_RELEASE_BELOW = 10 ** 18\n"            # "short", whatever the test machine has
        "C.commit_frees = lambda wait_s=None: None\n"
        "runpy.run_path(sys.argv[1], run_name='__main__')\n")
    python = fake_python(tmp_path, f'exec {sys.executable} {driver} "$@"\n')
    rc, _ = run_hook(hook_text(python, os.path.join(SCRIPTS, "gc_stop.py")))
    assert rc == 0 and not ballast.exists() and keep.exists()


def test_stop_hook_is_part_of_the_runtime_guard_and_goes_with_it(env):
    G.runtime_install()
    assert os.stat(C.RT_STOP).st_mode & stat.S_IXUSR and G.runtime_status()["hook_stop"]
    assert os.path.exists(os.path.join(os.path.dirname(open(C.RT_STOP).read().split("S=")[1].split()[0]), "gc_stop.py"))
    assert G.runtime_cleanup() is True and not os.path.exists(C.RT_STOP)


def test_stop_hook_is_packaged_and_executable():
    sys.path.insert(0, PLUGIN)
    import build
    plist = build.stage()[1]
    assert "0755) etc/rc.syshook.d/stop/01-guardedchange" in plist
    assert "opnsense/scripts/guardedchange/gc_stop.py" in plist


# ------------------------------------------------------------------ fix 3: the PHP helpers do not need php.ini

def test_php_helpers_get_opnsense_include_path(env, tmp_path, monkeypatch):
    php = tmp_path / "php"
    php.write_text("#!" + sys.executable + "\nimport json, sys\nprint(json.dumps({'argv': sys.argv[1:]}))\n")
    php.chmod(0o755)
    monkeypatch.setattr(C, "PHP", str(php))
    argv = T.run_php("gc_rules.php", "get", "x")["argv"]
    assert argv == ["-d", INCLUDE, os.path.join(C.HERE, "gc_rules.php"), "get", "x"]


# ------------------------------------------------------------------ fix 4: nothing is waited for without a limit

def unkillable(monkeypatch):
    """A process stuck in the kernel: it never answers and SIGKILL does not end it."""
    seen = {"waits": [], "killed": 0}

    class Stuck:
        returncode = None
        stdout = stderr = None

        def __init__(self, cmd, **k):
            seen["cmd"] = list(cmd)

        def communicate(self, input=None, timeout=None):
            seen["waits"].append(timeout)
            assert timeout is not None, "waited without a limit"
            raise subprocess.TimeoutExpired("x", timeout)

        def wait(self, timeout=None):
            seen["waits"].append(timeout)
            assert timeout is not None, "waited without a limit for a process that cannot die"
            raise subprocess.TimeoutExpired("x", timeout)

        def kill(self):
            seen["killed"] += 1

        def poll(self):
            return None

        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.wait()
    monkeypatch.setattr(C.subprocess, "Popen", Stuck)
    return seen


def test_sh_gives_up_on_a_process_that_cannot_die(env, monkeypatch):
    seen = unkillable(monkeypatch)
    with pytest.raises(subprocess.TimeoutExpired):
        C.sh("/sbin/pfctl", "-sr", timeout=60)
    assert seen["waits"] == [60, C.KILL_WAIT_S] and seen["killed"] == 1


@pytest.mark.parametrize("lock_free,error", [(True, subprocess.TimeoutExpired), (False, T.ConfigLockBusy)])
def test_a_php_helper_that_cannot_die_is_given_up_on(env, monkeypatch, lock_free, error):
    seen = unkillable(monkeypatch)
    monkeypatch.setattr(T, "config_lock_free", lambda: lock_free)
    with pytest.raises(error):
        T.run_php("gc_rules.php", "get", "x")
    assert seen["waits"][0] == T.PHP_TIMEOUT and seen["killed"] == 1 and len(seen["waits"]) == 2


def real_syslog(monkeypatch):
    """The env fixture replaces syslog; this one needs the real function back."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("gc_common_fresh", os.path.join(SCRIPTS, "gc_common.py"))
    fresh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fresh)
    return fresh


def test_a_hanging_logger_holds_up_nothing(monkeypatch):
    fresh = real_syslog(monkeypatch)
    fresh.log = lambda *a, **k: {}
    seen = unkillable(monkeypatch)
    fresh.syslog("user.crit", {"a": 1})                    # no exception, no unlimited wait
    assert seen["cmd"][0] == "logger" and seen["waits"] == [5, 5] and seen["killed"] == 1


# ------------------------------------------------------------------ fix 4: the time budget of the early boot hook

class Clock:
    def __init__(self):
        self.t = 100.0


@pytest.fixture
def boot(env, monkeypatch):
    """The early hook with a monotonic clock of ours; a rollback of the fake type takes `took` seconds."""
    clock = Clock()
    monkeypatch.setattr(C, "time", types.SimpleNamespace(monotonic=lambda: clock.t, sleep=time.sleep, time=time.time))
    monkeypatch.setattr(C, "sh", lambda *a, **k: subprocess.CompletedProcess(a, 0, "", ""))
    env.took, env.clock_, env.parts = 0, clock, []

    def rollback(self, j, boot=False):
        env.parts.append((j.d.get("n"), boot))
        clock.t += env.took
        if boot:
            j.d["pf_verification_pending"] = True
        j.d["state"], j.d["finished_at"] = "rolled_back", C.now()
    monkeypatch.setattr(Fake, "rollback", rollback)
    return env


def changeset():
    parts = [{"type": "fake_148", "change": {"type": "fake_148", "op": "x"}, "state": "applied", "n": n}
             for n in (1, 2, 3)]
    journal(type="changeset", change={"type": "changeset", "op": "apply", "parts": [p["change"] for p in parts]},
            parts=parts, deadline_ts=C.now() + 100)


def test_the_early_hook_stops_between_the_parts_of_a_change_set(boot):
    changeset()
    boot.took = 200
    G.cmd_recover("early")
    d = G.read(OP)
    assert [n for n, _ in boot.parts] == [3, 2], "a part that started is finished, no new one after 300 s"
    assert [p["state"] for p in d["parts"]] == ["applied", "rolled_back", "rolled_back"]
    assert d["state"] == "rollback_blocked" and d["blocked_reason"] == "boot_budget" and d["attempts"] == 0
    assert "rollback_deferred_boot_budget" in boot.alerts
    assert "rollback_blocked_by_config_lock" not in boot.alerts
    G.cmd_recover("start")                                     # after the boot: no budget, the rest is done
    d = G.read(OP)
    assert boot.parts == [(3, True), (2, True), (1, False)] and d["state"] == "rolled_back"
    assert d["pf_verification_pending"], "the parts restored during boot are still verified"


def test_the_budget_never_keeps_a_single_change_from_its_rollback(boot):
    """Control: passes on 0.1.47, too."""
    journal(deadline_ts=C.now() + 100)
    boot.took = 10_000
    G.cmd_recover("early")
    assert G.read(OP)["state"] == "rolled_back" and len(boot.parts) == 1


def test_only_the_early_hook_has_a_budget(boot):
    """Control: passes on 0.1.47, too."""
    changeset()
    boot.took = 10_000
    G.do_expire(OP, "dead-man")
    assert [n for n, _ in boot.parts] == [3, 2, 1] and G.read(OP)["state"] == "rolled_back"


def test_the_budget_never_shortens_a_running_call(env, monkeypatch):
    """Control: a PHP helper that may be writing config.xml keeps its full limit however little budget is left."""
    seen = []
    if not hasattr(C, "run_limited"):
        pytest.skip("0.1.47")
    monkeypatch.setattr(C, "run_limited", lambda cmd, timeout: seen.append(timeout)
                        or subprocess.CompletedProcess(cmd, 0, "{}", ""))
    C.set_budget(0.001)
    time.sleep(0.01)
    T.run_php("gc_rules.php", "restore3")
    assert seen == [T.PHP_TIMEOUT]


def test_no_false_ha_alarm_when_the_budget_is_used_up(boot):
    journal(state="rolled_back", sync_hold_active=True, sync_hold={"held": True, "target": TARGET})
    C.set_budget(0)
    j = G.Journal(OP)
    try:
        assert G.release_sync(j) is False
    finally:
        j.close()
    assert "ha_sync_target_not_restored" not in boot.alerts and G.read(OP)["sync_hold_active"]


def test_a_hanging_pfctl_does_not_keep_the_early_hook_from_the_rollback(env, monkeypatch):
    journal(deadline_ts=C.now() + 100)

    def sh(*cmd, **k):
        if cmd[0] == "/sbin/pfctl":
            raise subprocess.TimeoutExpired("pfctl", k.get("timeout", 60))
        return subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(C, "sh", sh)
    G.cmd_recover("early")
    assert Fake.calls == [True] and G.read(OP)["state"] == "rolled_back"


# ------------------------------------------------------------------ a single "busy" is asked again

def firmware(monkeypatch, *answers):
    fresh = real_syslog(monkeypatch)
    asked, queue = [], list(answers)

    def sh(*cmd, **k):
        asked.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, queue.pop(0) + "\n", "")
    fresh.sh = sh
    fresh.BUSY_RECHECK_S = 0
    return fresh.firmware_busy(), len(asked)


def test_a_busy_answer_that_was_only_another_question_is_not_busy(monkeypatch):
    assert firmware(monkeypatch, "busy", "ready") == (False, 2)


def test_a_real_update_stays_busy(monkeypatch):
    assert firmware(monkeypatch, "busy", "busy") == (True, 2)


def test_ready_is_asked_once(monkeypatch):
    """Control: passes on 0.1.47, too."""
    assert firmware(monkeypatch, "ready") == (False, 1)
