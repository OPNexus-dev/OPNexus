"""0.1.46: the faster waits keep their meaning - nothing is assumed ready, done or unchanged without the proof."""
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_common as C  # noqa: E402
import gc_guard as G  # noqa: E402
import gc_probe as P  # noqa: E402


class Proc:
    def __init__(self, rc=None):
        self.rc = rc

    def poll(self):
        return self.rc


def test_a_capture_is_ready_only_when_tcpdump_says_so(tmp_path):
    err = tmp_path / "a.err"
    err.write_text("tcpdump: listening on vtnet0, link-type EN10MB (Ethernet), snapshot length 262144 bytes\n")
    assert P.capture_ready(str(err), Proc(), time.monotonic() + 1)
    err.write_text("tcpdump: vtnet0: No such device\n")
    assert not P.capture_ready(str(err), Proc(rc=1), time.monotonic() + 1)        # ended
    assert not P.capture_ready(str(err), Proc(), time.monotonic() + 0.1)          # never says it listens
    assert not P.capture_ready(str(tmp_path / "missing"), Proc(rc=1), time.monotonic() + 1)


@pytest.fixture
def jobs(tmp_path, monkeypatch):
    monkeypatch.setattr(P, "JOBS", str(tmp_path))
    return tmp_path


def test_result_long_poll_answers_when_the_result_appears(jobs, monkeypatch):
    job = "0123456789ab"
    (jobs / f"{job}.state.json").write_text(json.dumps({"state": "running", "pid": os.getpid()}))
    real = time.sleep
    calls = []

    def sleep(s):
        calls.append(s)
        if len(calls) == 3:
            (jobs / f"{job}.result.json").write_text(json.dumps({"overall": "passed"}))
        real(0.01)
    monkeypatch.setattr(P.time, "sleep", sleep)
    t0 = time.monotonic()
    assert P.cmd_result(job, 8)["result"] == {"overall": "passed"}
    assert time.monotonic() - t0 < 2 and len(calls) == 3


@pytest.mark.parametrize("wait", [0, None, "", "x", -5])
def test_result_without_a_wait_answers_at_once(jobs, wait):
    job = "0123456789ab"
    (jobs / f"{job}.state.json").write_text(json.dumps({"state": "running", "pid": os.getpid()}))
    t0 = time.monotonic()
    assert P.cmd_result(job, wait)["state"] == "running"
    assert time.monotonic() - t0 < 0.5


def test_result_long_poll_does_not_wait_for_a_dead_or_unknown_run(jobs):
    t0 = time.monotonic()
    assert P.cmd_result("0123456789ab", 8)["status"] == "not_found"
    (jobs / "0123456789ab.state.json").write_text(json.dumps({"state": "running", "pid": 2 ** 22 + 1}))
    assert P.cmd_result("0123456789ab", 8)["state"] == "lost"
    assert time.monotonic() - t0 < 1


def test_result_long_poll_is_bounded(jobs, monkeypatch):
    monkeypatch.setattr(P, "RESULT_WAIT_MAX", 0.3)
    (jobs / "0123456789ab.state.json").write_text(json.dumps({"state": "running", "pid": os.getpid()}))
    t0 = time.monotonic()
    assert P.cmd_result("0123456789ab", 3600)["state"] == "running"
    assert time.monotonic() - t0 < 2


OP = "11111111-2222-3333-4444-555555555555"


def test_dead_man_a_must_report_its_timer_loop(tmp_path, monkeypatch):
    monkeypatch.setattr(C, "RUNDIR", str(tmp_path))
    monkeypatch.setattr(G, "DEADMAN_START_LIMIT", 0.3)
    for tag in ("a", "b"):
        open(G.pidfile(OP, tag), "w").write(str(os.getpid()))
    assert not G.deadman_ready(OP)                    # alive but silent: not ready after the limit
    open(G.pidfile(OP, "a"), "w").write(str(2 ** 22 + 1))
    t0 = time.monotonic()
    monkeypatch.setattr(G, "DEADMAN_START_LIMIT", 10)
    assert not G.deadman_ready(OP) and time.monotonic() - t0 < 1          # died: no waiting
    open(G.pidfile(OP, "a"), "w").write(str(os.getpid()))
    open(G.readyfile(OP), "w").write("1")
    assert G.deadman_ready(OP)


def test_the_monitor_dead_man_writes_the_mark(tmp_path, monkeypatch):
    monkeypatch.setattr(C, "RUNDIR", str(tmp_path))
    states = iter(["armed", "confirmed"])
    monkeypatch.setattr(G, "read", lambda op: {"deadline_ts": C.now() + 30, "state": next(states, "confirmed")})
    monkeypatch.setattr(G, "monitor_once", lambda op, seen: None)
    monkeypatch.setattr(G.time, "sleep", lambda s: None)
    G.cmd_expire(OP, False, True)
    assert os.path.exists(G.readyfile(OP))


def test_freebsd_version_is_remembered_for_exactly_this_kernel_file(tmp_path, monkeypatch):
    kernel = tmp_path / "kernel"
    kernel.write_text("a")
    monkeypatch.setattr(C, "KERNEL", str(kernel))
    monkeypatch.setattr(C, "FBSD_CACHE", str(tmp_path / "v.json"))
    calls, ver = [], {"v": "15.1-RELEASE-p3"}

    def sh(*cmd, **kw):
        calls.append(cmd)
        return type("R", (), {"stdout": ver["v"] + "\n"})()
    monkeypatch.setattr(C, "sh", sh)
    assert C.freebsd_version() == C.freebsd_version() == "15.1-RELEASE-p3" and len(calls) == 1
    ver["v"] = "15.2-RELEASE"
    kernel.write_text("a new kernel")
    assert C.freebsd_version() == "15.2-RELEASE" and len(calls) == 2
    (tmp_path / "v.json").write_text("[not json")
    assert C.freebsd_version() == "15.2-RELEASE" and len(calls) == 3
