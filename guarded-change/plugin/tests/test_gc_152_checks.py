"""0.1.52: the checks after a test run. IPv6: the isolation capture must see neighbor discovery for the test address
(and nothing else), and the cleanup check must read IPv6 states and routes. Errors of the teardown reach the result."""
import ctypes
import ipaddress
import json
import os
import re
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import gc_common as C  # noqa: E402
import gc_probe as P  # noqa: E402
_cdll = ctypes.CDLL
ctypes.CDLL = lambda name, *a, **k: object() if name == "libc.so.7" else _cdll(name, *a, **k)   # FreeBSD libc: not here
import gc_shim as SHIM  # noqa: E402
ctypes.CDLL = _cdll
from test_gc_148_review2 import _run_block_probe  # noqa: E402

TIP6 = "2001:db8:c2:10::195"


def done(cmd, rc=0, out="", err=""):
    return subprocess.CompletedProcess(cmd, rc, out, err)


# ------------------------------------------------------------------ 1: what the LAN capture takes

def test_the_ipv4_filter_is_unchanged():
    assert P.lan_filter("203.0.113.199") == "host 203.0.113.199 or (arp and host 203.0.113.199)"


@pytest.mark.parametrize("tip", [TIP6, "2001:db8:1:2:3:4:5:6", "2001:db8::ffff:ff00"])
def test_the_ipv6_filter_adds_solicitations_and_advertisements_for_exactly_the_test_address(tip):
    f = P.lan_filter(tip)
    head = f"host {tip} or (arp and host {tip}) or "
    assert f.startswith(head), "everything taken before is still taken"
    m = re.fullmatch(r"\(icmp6 and \(ip6\[40\] == 135 or ip6\[40\] == 136\) and (.+)\)", f[len(head):])
    assert m, f
    words = re.findall(r"ip6\[(\d+):4\] == (0x[0-9a-f]+)", m.group(1))
    # the target address of the message: 40 bytes IPv6 header + 8 bytes ICMPv6, all four words of it
    assert [int(o) for o, _ in words] == [48, 52, 56, 60]
    got = b"".join(int(w, 16).to_bytes(4, "big") for _, w in words)
    assert ipaddress.ip_address(got) == ipaddress.ip_address(tip)


def test_the_run_captures_the_lan_with_that_filter(tmp_path, monkeypatch):
    asked = []
    monkeypatch.setattr(P, "lan_filter", lambda tip: asked.append(tip) or "host 10.0.0.9")
    _run_block_probe(tmp_path, monkeypatch)
    assert asked == ["10.0.0.9"]


def test_neighbor_discovery_frames_are_told_apart():
    own = "bc:24:11:a0:44:d1"
    dad = ("1.000001 02:00:00:00:00:99 > 33:33:ff:00:01:95, ethertype IPv6 (0x86dd), length 86: :: > ff02::1:ff00:195: "
           f"ICMP6, neighbor solicitation, who has {TIP6}, length 32")
    mine = (f"1.000002 {own} > 33:33:ff:00:01:95, ethertype IPv6 (0x86dd), length 86: fe80::1 > ff02::1:ff00:195: "
            f"ICMP6, neighbor solicitation, who has {TIP6}, length 32")
    assert [f["kind"] for f in P.describe_lan_frames([dad, mine], {own})] == ["foreign_arp", "firewall_arp"]


# ------------------------------------------------------------------ 2: the cleanup check reads IPv6

def verify(monkeypatch, tip, states, route_if="vtnet1_vlan10"):
    calls = []

    def sh(*cmd, **kw):
        calls.append(cmd)
        if cmd[0] == "/sbin/route":
            if (":" in tip) != ("-inet6" in cmd):
                return done(cmd, 1, "", "route: bad address")          # what route(8) says without -inet6
            return done(cmd, 0, f"  interface: {route_if}\n")
        if cmd[0] == "/sbin/pfctl":
            return done(cmd, 0, states)
        if cmd[0] in ("/usr/sbin/jls", "/sbin/ifconfig"):
            return done(cmd, 1)
        return done(cmd)
    monkeypatch.setattr(C, "sh", sh)
    return P.verify_cleanup("p1", tip)


@pytest.mark.parametrize("tip, line", [
    (TIP6, f"all tcp 2001:db8:51::2[7300] <- {TIP6}[40001]       FIN_WAIT_2:FIN_WAIT_2"),
    (TIP6, f"all udp 2001:db8:1::5[53000] ({TIP6}[40002]) -> 2001:db8:51::2[53]       SINGLE:NO_TRAFFIC"),
    (TIP6, f"all ipv6-icmp fe80::200:5eff:fe00:5301[11518] -> {TIP6}[135]       NO_TRAFFIC:NO_TRAFFIC"),
    ("2001:DB8:C2:10:0::0195", f"all tcp 2001:db8:51::2[7300] <- {TIP6}[40001]       ESTABLISHED:ESTABLISHED"),
    ("203.0.113.199", "all tcp 198.51.100.2:7300 <- 203.0.113.199:40001       FIN_WAIT_2:FIN_WAIT_2"),
    ("203.0.113.199", "all tcp 10.0.0.1:5000 (203.0.113.199:40001) -> 198.51.100.2:443       ESTABLISHED:ESTABLISHED"),
])
def test_a_left_over_state_of_the_test_address_is_seen(tip, line, monkeypatch):
    r = verify(monkeypatch, tip, line + "\n")
    assert r["ok"] is False and r["left"] == ["1 pf state(s) of the test ip"], r


@pytest.mark.parametrize("tip, line", [
    (TIP6, f"all tcp 2001:db8:51::2[7300] <- {TIP6}0[40001]       FIN_WAIT_2:FIN_WAIT_2"),
    (TIP6, "all tcp 2001:db8:51::2[7300] <- 2001:db8:c2:10::4[40001]       FIN_WAIT_2:FIN_WAIT_2"),
    ("203.0.113.19", "all tcp 198.51.100.2:7300 <- 203.0.113.199:40001       FIN_WAIT_2:FIN_WAIT_2"),
])
def test_states_of_other_addresses_do_not_count(tip, line, monkeypatch):
    assert verify(monkeypatch, tip, line + "\n")["ok"] is True


@pytest.mark.parametrize("tip", [TIP6, "203.0.113.199"])
def test_a_left_over_return_route_is_seen(tip, monkeypatch):
    assert verify(monkeypatch, tip, "", route_if="gcrp1")["left"] == ["return route"]


# ------------------------------------------------------------------ 3: teardown errors reach the stored result

def step(step_name, error):
    return json.dumps({"t": 1.0, "msg": "teardown.step_failed", "step": step_name, "error": error})


def test_only_errors_are_taken_from_what_the_test_client_wrote():
    text = "\n".join([
        json.dumps({"msg": "relay.ready"}), step("states", "TimeoutExpired: pfctl"),
        json.dumps({"msg": "cleanup.done", "actions": ["jail_removed", "tun_client_reclaim_failed:busy",
                                                       "states:killed 0 states"]}),
        "Traceback (most recent call last):", '  File "gc_shim.py", line 1', "OSError: boom", ""])
    assert P.teardown_errors(text) == [
        "states: TimeoutExpired: pfctl", "tun_client_reclaim_failed:busy",
        'test client: Traceback (most recent call last): / File "gc_shim.py", line 1 / OSError: boom']
    assert P.teardown_errors(json.dumps({"msg": "cleanup.done", "actions": ["jail_removed"]})) == []
    assert P.teardown_errors("test ip 203.0.113.199 has an ARP entry: ? (203.0.113.199) at ...\n") == []  # a refusal


def test_a_connection_that_is_already_gone_is_not_an_error(monkeypatch):
    logged = []
    monkeypatch.setattr(SHIM, "log", lambda msg, **kv: logged.append(kv))
    for said, errors in (("tcpdrop: a 1 b 2: No such process", 0), ("tcpdrop: a 1 b 2: Operation not permitted", 1)):
        logged.clear()
        monkeypatch.setattr(SHIM, "sh", lambda *cmd, **kw: done(cmd, 0, f"tcpdrop 10.0.0.1 1 10.0.0.9 2\n")
                            if cmd[1] == "-l" else done(cmd, 1, "", said))
        SHIM.drop_local_connections("10.0.0.9")
        assert len(logged) == errors, said


def run_job(monkeypatch, tmp_path, run_probes, shim_err=None):
    jobs = tmp_path / "jobs"
    (jobs / "abc").mkdir(parents=True)
    (jobs / "abc.spec.json").write_text("{}")
    if shim_err is not None:
        (jobs / "abc" / "shim.err").write_text(shim_err)
    monkeypatch.setattr(P, "JOBS", str(jobs))
    monkeypatch.setattr(P, "PROBE_LOCK", str(tmp_path / "probe.lock"))
    monkeypatch.setattr(C, "log", lambda *a, **k: None)
    monkeypatch.setattr(P, "run_probes", run_probes)
    P.cmd_run("abc")
    assert not (jobs / "abc").exists()
    return json.loads((jobs / "abc.result.json").read_text())


def test_teardown_errors_are_part_of_the_stored_result(monkeypatch, tmp_path):
    res = run_job(monkeypatch, tmp_path, lambda spec: {"overall": "passed", "cleanup": {"ok": True, "left": [],
                  "errors": ["tun: ifconfig gcrp1 destroy -> 1: busy"]}}, step("local_connections", "boom") + "\n")
    assert res["teardown_errors"] == ["local_connections: boom", "tun: ifconfig gcrp1 destroy -> 1: busy"]
    assert res["overall"] == "passed" and "errors" not in res["cleanup"], "the verdict is not touched"


def test_teardown_errors_survive_a_run_that_failed(monkeypatch, tmp_path):
    def boom(spec):
        raise RuntimeError("client gone")
    res = run_job(monkeypatch, tmp_path, boom, step("states", "boom"))
    assert res["overall"] == "inconclusive" and res["teardown_errors"] == ["states: boom"]


def test_a_clean_run_has_no_teardown_key(monkeypatch, tmp_path):
    res = run_job(monkeypatch, tmp_path, lambda spec: {"overall": "passed", "cleanup": {"ok": True, "left": []}},
                  json.dumps({"msg": "relay.stop"}) + "\n")
    assert "teardown_errors" not in res


def test_a_test_client_that_ends_badly_is_noted(tmp_path, monkeypatch):
    r = _run_block_probe(tmp_path, monkeypatch)              # its fake client dies of the signal: status -15
    with open(os.path.join(P.JOBS, "abcabcabcabc", "shim.err")) as f:
        assert P.teardown_errors(f.read()) == ["test_client: ended with status -15"]
    assert r["overall"] == "passed"


def test_failing_teardown_commands_are_reported(monkeypatch, tmp_path):
    logged = []
    monkeypatch.setattr(SHIM, "STATE_DIR", str(tmp_path))
    monkeypatch.setattr(SHIM, "log", lambda msg, **kv: logged.append((msg, kv)))

    def sh(*cmd, check=True, timeout=None):
        if cmd == ("tcpdrop", "-l", "-a"):
            return done(cmd, 0, f"tcpdrop 2001:db8::4 7300 {TIP6} 40001\n")
        if cmd[:2] == ("route", "-n"):
            return done(cmd, 0, "  interface: gcrp1\n")
        if cmd[0] in ("tcpdrop", "pfctl") or cmd[:2] in (("route", "delete"), ("jail", "-r")) or cmd[-1] == "destroy":
            return done(cmd, 1, "", "nope")
        return done(cmd)
    monkeypatch.setattr(SHIM, "sh", sh)
    SHIM.save_state({"run": "p1", "iface": "lan", "test_ip": TIP6, "jail": "gcp1", "tun_client": "gccp1",
                     "tun_return": "gcrp1", "steps": [{"step": s} for s in ("tun_client", "tun_return", "jail", "route6")]})
    assert SHIM.cleanup("p1") == 0 and not (tmp_path / "p1.json").exists()
    failed = {kv["step"] for m, kv in logged if m == "teardown.step_failed"}
    assert failed == {"local_connection", "states", "return_route", "jail", "tun"}
    assert all(kv["error"].endswith("-> 1: nope") for m, kv in logged if m == "teardown.step_failed")
