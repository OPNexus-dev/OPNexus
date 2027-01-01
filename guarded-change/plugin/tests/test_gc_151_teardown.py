"""0.1.51: tearing down the test client. A late answer of a probe destination must never follow the routing table back
to the source LAN: states and the firewall's own connections are ended while the return path still leads to the test
client. And a LAN frame that does appear is named in the result - the verdict stays "inconclusive"."""
import ctypes
import json
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import gc_probe as P  # noqa: E402
_cdll = ctypes.CDLL
ctypes.CDLL = lambda name, *a, **k: object() if name == "libc.so.7" else _cdll(name, *a, **k)   # FreeBSD libc: not here
import gc_shim as SHIM  # noqa: E402
ctypes.CDLL = _cdll
from test_gc_148_review2 import _run_block_probe  # noqa: E402

FD_CLIENT, FD_RETURN = 901, 902
ADDRS = {"inet": ("203.0.113.199", "203.0.113.4/24", "203.0.113.4"),
         "inet6": ("2001:db8:5c:10::195", "2001:db8:5c:10::4/64", "2001:db8:5c:10::4")}


def listing(tip, fw):
    """`tcpdrop -l -a`: two connections of the test client, the rest belongs to others."""
    return "\n".join([f"tcpdrop {fw} 7300 {tip} 40001", f"tcpdrop {fw} 7301 {tip} 40002",
                      "tcpdrop 192.0.2.60 22 192.0.2.34 53932", f"tcpdrop {fw} 443 {tip}0 40003", ""])


class Fw:
    """Records, in order, every command and every close of a tun."""

    def __init__(self, monkeypatch, tmp_path, v="inet", broken=()):
        self.tip, self.cidr, self.addr = ADDRS[v]
        self.v6 = v == "inet6"
        self.events, self.broken, self.logged = [], broken, []
        monkeypatch.setattr(SHIM, "STATE_DIR", str(tmp_path))
        monkeypatch.setattr(SHIM, "sh", self.sh)
        monkeypatch.setattr(SHIM, "log", lambda msg, **kv: self.logged.append((msg, kv)))
        monkeypatch.setattr(SHIM, "setup", self.setup)
        monkeypatch.setattr(SHIM, "relay", lambda *a: None)
        monkeypatch.setattr(SHIM.os, "close", self.close)
        self._close = _REAL_CLOSE

    def state(self):
        route = "route6" if self.v6 else "route"
        return {"run": "p1", "iface": "vtnet1_vlan10", "test_ip": self.tip, "jail": "gcp1", "tun_client": "gccp1",
                "tun_return": "gcrp1", "steps": [{"step": "tun_client"}, {"step": "tun_return"}, {"step": "jail"},
                                                  {"step": route}]}

    def setup(self, args):
        st = self.state()
        SHIM.save_state(st)
        return st, FD_CLIENT, FD_RETURN

    def close(self, fd):
        if fd not in (FD_CLIENT, FD_RETURN):
            return self._close(fd)
        self.events.append(("close", fd))
        if "close" in self.broken:
            raise OSError(9, "Bad file descriptor")

    def sh(self, *cmd, check=True, timeout=None):
        self.events.append(cmd)
        for b in self.broken:
            if (b == "tcpdrop-list" and cmd == ("tcpdrop", "-l", "-a")) or (b == "tcpdrop-one" and cmd[0] == "tcpdrop"
                                                                            and cmd[1] != "-l") or \
                    (b == "pfctl" and cmd[:2] == ("pfctl", "-k")) or (b == "route" and cmd[:2] == ("route", "delete")):
                raise subprocess.TimeoutExpired(cmd, timeout or 0)
        out = ""
        if cmd == ("tcpdrop", "-l", "-a"):
            out = listing(self.tip, self.addr)
        elif cmd[:2] == ("route", "-n"):
            out = "  interface: gcrp1\n"
        return subprocess.CompletedProcess(cmd, 0, out, "")

    def run(self, monkeypatch):
        argv = ["gc_shim.py", "up", "--run", "p1", "--iface", "vtnet1_vlan10", "--iface-cidr", self.cidr,
                "--test-ip", self.tip] + (["--divert-addr", "203.0.113.4"] if self.v6 else [])
        monkeypatch.setattr(sys, "argv", argv)
        SHIM.main()

    def where(self, pred):
        return [n for n, e in enumerate(self.events) if pred(e)]

    def kills(self):
        return self.where(lambda e: e[:2] == ("pfctl", "-k"))

    def closes(self):
        return self.where(lambda e: e[0] == "close")

    def drops(self):
        return [e for e in self.events if e[0] == "tcpdrop" and e[1] != "-l"]


_REAL_CLOSE = os.close


def gone(tmp_path):
    return not (tmp_path / "p1.json").exists()


# ------------------------------------------------------------------ A: states before the tun closes

@pytest.mark.parametrize("v", ["inet", "inet6"])
def test_states_are_killed_before_the_tun_closes(v, monkeypatch, tmp_path):
    fw = Fw(monkeypatch, tmp_path, v)
    fw.run(monkeypatch)
    assert fw.closes() and len(fw.closes()) == 2
    first_close = fw.closes()[0]
    before = [fw.events[n] for n in fw.kills() if n < first_close]
    anyv = "::/0" if v == "inet6" else "0.0.0.0/0"
    assert before == [("pfctl", "-k", fw.tip), ("pfctl", "-k", anyv, "-k", fw.tip), ("pfctl", "-k", "nat", "-k", fw.tip)]
    # nothing that removes the return path comes before either
    removes = fw.where(lambda e: e[:2] in (("route", "delete"), ("jail", "-r")) or e[-1] == "destroy")
    assert removes and min(removes) > first_close
    assert [n for n in fw.kills() if n > first_close], "cleanup() still kills once more at the end"
    assert gone(tmp_path)


def test_states_are_killed_before_the_tun_closes_when_the_relay_fails(monkeypatch, tmp_path):
    fw = Fw(monkeypatch, tmp_path)

    def relay(*a):
        raise OSError(12, "socket(AF_DIVERT): no memory")
    monkeypatch.setattr(SHIM, "relay", relay)
    with pytest.raises(OSError):
        fw.run(monkeypatch)
    assert fw.kills()[0] < fw.closes()[0] and gone(tmp_path)


@pytest.mark.parametrize("v", ["inet", "inet6"])
def test_the_cleanup_after_a_crash_ends_traffic_before_it_removes_anything(v, monkeypatch, tmp_path):
    fw = Fw(monkeypatch, tmp_path, v)
    fw.setup(None)                                       # a shim that died: only its state file is left
    assert SHIM.cleanup("p1") == 0
    removes = fw.where(lambda e: e[:2] in (("route", "delete"), ("jail", "-r")) or e[-1] == "destroy")
    assert len(fw.drops()) == 2 and fw.kills()[2] < min(removes) and gone(tmp_path)


# ------------------------------------------------------------------ B: the firewall's own connections

@pytest.mark.parametrize("v", ["inet", "inet6"])
def test_local_connections_of_the_test_address_are_dropped_before_the_states(v, monkeypatch, tmp_path):
    fw = Fw(monkeypatch, tmp_path, v)
    fw.run(monkeypatch)
    want = [("tcpdrop", fw.addr, "7300", fw.tip, "40001"), ("tcpdrop", fw.addr, "7301", fw.tip, "40002")]
    assert fw.drops()[:2] == want and set(fw.drops()) == set(want), "only connections of the test address"
    first = fw.where(lambda e: e[0] == "tcpdrop" and e[1] != "-l")[1]
    assert first < fw.kills()[0] < fw.closes()[0]


def test_only_the_far_end_that_is_exactly_the_test_address_counts():
    text = "\n".join([
        "tcpdrop 203.0.113.4 7300 203.0.113.199 40001",
        "tcpdrop ::ffff:203.0.113.4 8080 ::ffff:203.0.113.199 40002",     # dual-stack listener
        "tcpdrop 203.0.113.4 7300 203.0.113.19 40003",                    # prefix of the address
        "tcpdrop 203.0.113.4 7300 203.0.113.1990 40004",                  # not an address
        "tcpdrop 203.0.113.199 40005 198.51.100.2 7300",                  # it is the near end, not the far end
        "tcpdrop 203.0.113.4 7300 203.0.113.200 203.0.113.199",           # only in another column
        "usage: tcpdrop [-l] -a", "tcpdrop 203.0.113.4 7300 203.0.113.199", "",
    ])
    assert SHIM.test_connections(text, "203.0.113.199") == [
        ["203.0.113.4", "7300", "203.0.113.199", "40001"],
        ["::ffff:203.0.113.4", "8080", "::ffff:203.0.113.199", "40002"]]
    six = "\n".join(["tcpdrop 2001:db8::4 7300 2001:db8::195 40001", "tcpdrop 2001:db8::4 7300 2001:db8::1950 40002",
                     "tcpdrop fe80::1%vtnet0 22 fe80::2%vtnet0 5"])
    assert SHIM.test_connections(six, "2001:0db8:0:0::195") == [["2001:db8::4", "7300", "2001:db8::195", "40001"]]


# ------------------------------------------------------------------ nothing that fails skips the rest

@pytest.mark.parametrize("broken", ["tcpdrop-list", "tcpdrop-one", "pfctl", "close", "route"])
def test_a_failing_teardown_step_skips_nothing(broken, monkeypatch, tmp_path):
    fw = Fw(monkeypatch, tmp_path, broken=(broken,))
    if broken == "route":                                # cleanup() may die on it: the traffic is already ended
        with pytest.raises(subprocess.TimeoutExpired):
            fw.run(monkeypatch)
        assert fw.kills()[0] < fw.closes()[0] and len(fw.closes()) == 2
        return
    fw.run(monkeypatch)
    assert fw.kills() and fw.kills()[0] < fw.closes()[0], "states are killed whatever else fails"
    assert len(fw.closes()) == 2
    assert [e for e in fw.events if e[-1] == "destroy"] and ("jail", "-r", "gcp1") in fw.events and gone(tmp_path)
    assert any(m == "teardown.step_failed" for m, _ in fw.logged) or broken == "tcpdrop-one"
    if broken == "pfctl":
        done = next(kv["actions"] for m, kv in fw.logged if m == "cleanup.done")
        assert any(a.startswith("states_kill_failed") for a in done)


def test_one_connection_that_cannot_be_dropped_does_not_stop_the_next(monkeypatch, tmp_path):
    fw = Fw(monkeypatch, tmp_path, broken=("tcpdrop-one",))
    SHIM.drop_local_connections(fw.tip)
    assert len(fw.drops()) == 2
    assert [kv["step"] for m, kv in fw.logged if m == "teardown.step_failed"] == ["local_connection"] * 2


# ------------------------------------------------------------------ C: what was on the source LAN

MAC = "bc:24:11:a0:44:d1"
FW_ARP = f"1672.580001 {MAC} > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), length 42: Request who-has 203.0.113.199 tell 203.0.113.4, length 28"
ALIEN_ARP = "1672.580002 02:00:00:00:00:99 > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), length 42: Request who-has 203.0.113.199 tell 203.0.113.77, length 28"
ALIEN_REPLY = f"1672.580003 02:00:00:00:00:99 > {MAC}, ethertype ARP (0x0806), length 60: Reply 203.0.113.199 is-at 02:00:00:00:00:99, length 46"
FW_PACKET = f"1672.580004 {MAC} > 02:00:00:00:00:99, ethertype IPv4 (0x0800), length 66: 198.51.100.2.7300 > 203.0.113.199.40001: Flags [F.], seq 1, ack 1, win 1027, length 0"
ALIEN_PACKET = f"1672.580005 02:00:00:00:00:99 > {MAC}, ethertype IPv4 (0x0800), length 74: 203.0.113.199.5353 > 203.0.113.4.53: 1+ A? example.org. (29)"
ALIEN_NA = f"1672.580006 02:00:00:00:00:99 > {MAC}, ethertype IPv6 (0x86dd), length 86: 2001:db8:5c:10::195 > 2001:db8:5c:10::4: ICMP6, neighbor advertisement, tgt is 2001:db8:5c:10::195, length 32"


def test_lan_frames_are_told_apart():
    seen = P.describe_lan_frames([FW_ARP, ALIEN_ARP, ALIEN_REPLY, FW_PACKET, ALIEN_PACKET, ALIEN_NA, "garbage"], {MAC})
    assert [(f["kind"], f["from_firewall"]) for f in seen] == [
        ("firewall_arp", True), ("foreign_arp", False), ("foreign_arp", False), ("test_ip_packet", True),
        ("test_ip_packet", False), ("foreign_arp", False), ("test_ip_packet", False)]
    assert seen[0]["frame"] == FW_ARP and len(P.describe_lan_frames(["x" * 999], set())[0]["frame"]) == 240


def test_own_macs_includes_the_carp_address(monkeypatch):
    monkeypatch.setattr(P.C, "sh", lambda *a, **k: subprocess.CompletedProcess(a, 0, f"vtnet1_vlan10: flags=1<UP>\n\tether "
                        f"{MAC.upper()}\n\tcarp: BACKUP vhid 130 advbase 1 advskew 100\n", ""))
    assert P.own_macs("vtnet1_vlan10") == {MAC, "00:00:5e:00:01:82"}


@pytest.mark.parametrize("frames, says", [
    ([FW_ARP], "1 ARP/NDP frame(s) of the firewall itself"),
    ([ALIEN_ARP], "1 ARP/NDP frame(s) of another device"),
    ([FW_PACKET], "1 packet(s) with the test ip sent by the firewall"),
    ([ALIEN_PACKET], "1 packet(s) with the test ip from another device"),
    ([FW_ARP] * 7 + [ALIEN_ARP], "7 ARP/NDP frame(s) of the firewall itself"),
])
def test_every_frame_on_the_source_lan_keeps_the_run_inconclusive_and_is_named(frames, says, tmp_path, monkeypatch):
    r = _run_block_probe(tmp_path, monkeypatch, lan="\n".join(frames) + "\n")
    assert r["overall"] == "inconclusive", r
    assert r["reason"].startswith("frames with the test ip appeared on the source LAN (isolation violated): ")
    assert says in r["reason"] and r["lan_frames_with_test_ip"] == len(frames)
    assert [f["frame"] for f in r["lan_frames"]] == frames[:P.LAN_FRAMES_MAX]
    json.dumps(r)


def test_a_clean_lan_capture_adds_nothing(tmp_path, monkeypatch):
    r = _run_block_probe(tmp_path, monkeypatch)
    assert r["overall"] == "passed" and r["lan_frames_with_test_ip"] == 0 and "lan_frames" not in r
