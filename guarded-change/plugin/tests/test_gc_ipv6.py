"""0.1.31 (B5.8): IPv6 - rule proof, shadow/preview families, the test client's packets and evidence (beta)."""
import os
import socket
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_effect as E  # noqa: E402
import gc_preflight as PF  # noqa: E402
import gc_probe as P  # noqa: E402
import gc_shadow as SH  # noqa: E402
import ctypes  # noqa: E402
_cdll = ctypes.CDLL
ctypes.CDLL = lambda name, *a, **k: object() if name == "libc.so.7" else _cdll(name, *a, **k)   # FreeBSD libc: not here
import gc_shim as SHIM  # noqa: E402
ctypes.CDLL = _cdll
import gc_type_rule as R  # noqa: E402
import gc_types as T  # noqa: E402

DEVS = {"lan": "vtnet1_vlan10", "wan": "vtnet0"}
TIP6, DST6 = "2001:db8:5c:10::195", "2001:db8:5c:30::2"
RULE6 = {"enabled": "1", "quick": "1", "interface": "lan", "direction": "in", "ipprotocol": "inet6", "protocol": "IPV6-ICMP",
         "source_net": "2001:db8:5c:10::/64", "destination_net": DST6, "action": "block", "log": "1", "statetype": "keep"}


# ------------------------------------------------------------------ rule proof

def test_an_ipv6_rule_has_its_expected_pf_representation():
    exp = E.expected(dict(RULE6), "vtnet1_vlan10", DEVS)
    assert exp["af"] == "inet6" and exp["proto"] == "ipv6-icmp" and exp["dst"] == DST6 and exp["src"] == "2001:db8:5c:10::/64"
    line = (f'block drop in log quick on vtnet1_vlan10 inet6 proto ipv6-icmp from 2001:db8:5c:10::/64 to {DST6} '
            'label "11111111-2222-3333-4444-555555555555"')
    got = E.parse(line)
    assert got["af"] == "inet6" and E.compare(exp, got) == {}
    v4 = E.parse(line.replace(" inet6 ", " inet "))
    assert "af" in E.compare(exp, v4)                        # the same rule loaded as IPv4 is a difference


@pytest.mark.parametrize("rule, why", [
    (dict(RULE6, destination_net="198.18.110.61"), "is not IPv6 like the rule"),
    (dict(RULE6, ipprotocol="inet46"), "ipprotocol"),
    (dict(RULE6, protocol="ICMP"), "does not fit inet6"),
    (dict(RULE6, ipprotocol="inet", destination_net="198.18.110.61"), "does not fit inet"),
])
def test_ipv6_rules_that_cannot_be_proven_are_refused(rule, why):
    with pytest.raises(E.NotProvable) as e:
        E.expected(rule, "vtnet1_vlan10", DEVS)
    assert why in str(e.value)


def test_an_ipv6_rule_needs_an_ipv6_test_client(monkeypatch):
    monkeypatch.setattr(R, "logical_interfaces", lambda: DEVS)
    R.check_rule_scope(dict(RULE6), "vtnet1_vlan10", TIP6)
    with pytest.raises(T.Refused) as e:
        R.check_rule_scope(dict(RULE6), "vtnet1_vlan10", "198.18.102.195")
    assert "IPv6 rule needs an IPv6 test client" in e.value.detail
    with pytest.raises(T.Refused):
        R.check_rule_scope(dict(RULE6, ipprotocol="inet46"), "vtnet1_vlan10", TIP6)


def test_rules_of_another_family_never_shadow():
    r = SH.rule_from_expected(E.expected(dict(RULE6), "vtnet1_vlan10", DEVS))
    v4_allow = SH.parse_any("pass in quick on vtnet1_vlan10 inet from (vtnet1_vlan10:network) to any flags S/SA keep state")
    v6_allow = SH.parse_any("pass in quick on vtnet1_vlan10 inet6 proto ipv6-icmp from any to any keep state")
    both = SH.parse_any("pass in quick on vtnet1_vlan10 proto ipv6-icmp from any to any keep state")
    ctx = {"networks": {"vtnet1_vlan10": "198.18.102.0/24"}, "known_ifaces": {"vtnet1_vlan10"}, "groups": {}}
    assert SH.covers(v4_allow, r, ctx) is False
    assert SH.covers(v6_allow, r, ctx) is True
    assert SH.covers(both, r, ctx) is True                    # no family given: both


# ------------------------------------------------------------------ test client packets and evidence

def _v6_pkt(nh, payload):
    return struct.pack("!IHBB", 6 << 28, len(payload), nh, 64) + socket.inet_pton(socket.AF_INET6, TIP6) + \
        socket.inet_pton(socket.AF_INET6, DST6) + payload


def test_the_shim_reads_ipv6_packets():
    tcp = SHIM.pkt_summary(_v6_pkt(6, struct.pack("!HH", 51234, 443) + b"\0" * 16))
    assert tcp == {"len": 60, "proto": 6, "src": TIP6, "dst": DST6, "hlim": 64, "v": 6, "sport": 51234, "dport": 443}
    echo = SHIM.pkt_summary(_v6_pkt(58, struct.pack("!BBHHH", 128, 0, 0, 4242, 1) + b"SC-ICMP"))
    assert echo["icmp_type"] == 128 and echo["sport"] == 4242
    v4 = bytes([0x45]) + b"\0" * 8 + bytes([6]) + b"\0" * 2 + socket.inet_aton("198.18.102.195") + socket.inet_aton("198.18.110.61") + struct.pack("!HH", 1, 2)
    assert SHIM.pkt_summary(v4)["src"] == "198.18.102.195"                 # IPv4 unchanged


def test_ipv6_evidence_is_matched_in_tcpdump_and_pf_formats():
    st = [{"if": "all", "proto": "ipv6-icmp", "left": f"{DST6}[4242]", "arrow": "<-", "right": f"{TIP6}[4242]", "st": "0:0",
           "rule": 70, "rlabel": "allow-lan6", "origif": "vtnet1_vlan10"}]
    r = {"probe": {"id": "ping6", "kind": "icmp", "dst": DST6, "expect": "answered"}, "client": {"result": "answered", "sport": 4242,
         "src": TIP6}, "states": st, "t0": 100.0, "t1": 101.0, "rules": {}, "counter_delta": {}}
    egress = ["100.5 bc:24:11:dd:c5:75 > 33:33:00:00:00:01, ethertype IPv6 (0x86dd), length 70: "
              f"2001:db8:5c:30::1 > {DST6}: ICMP6, echo request, id 4242, seq 1, length 16"]
    c = P.classify(r, {"pflog": [], "egress-vtnet1_vlan30": egress}, [{"sport": 4242, "dir": "out_of_jail"}], "vtnet1_vlan10", set(), True)
    assert c["verdict"] == "PASS", c["reasons"]
    blocked = dict(r, probe=dict(r["probe"], expect="drop", expect_rule="L6"), client={"result": "timeout", "sport": 4242, "src": TIP6},
                   states=[], rules={12: {"label": "L6", "action": "block", "packets": 1}})
    pl = [f"100.1 rule 12/0(match): block in on vtnet1_vlan10: {TIP6} > {DST6}: ICMP6, echo request, id 4242, seq 1, length 16"]
    c2 = P.classify(blocked, {"pflog": pl}, [{"sport": 4242, "dir": "out_of_jail"}], "vtnet1_vlan10", set(), True)
    assert c2["verdict"] == "PASS", c2["reasons"]


def test_pf_ipv6_states_are_found_by_address_and_port(monkeypatch):
    out = (f"all ipv6-icmp {DST6}[4242] <- {TIP6}[4242]       0:0\n"
           "   age 00:00:01, expires in 00:00:10, 1:1 pkts, 64:64 bytes, rule 70, rlabel allow-lan6\n"
           f"all tcp 198.18.110.61:443 <- 198.18.102.195:4242       ESTABLISHED:ESTABLISHED\n")
    import gc_common as C

    class Rr:
        stdout, returncode = out, 0
    monkeypatch.setattr(C, "sh", lambda *a, **k: Rr())
    sts = P.states_for(TIP6, 4242)
    assert len(sts) == 1 and sts[0]["proto"] == "ipv6-icmp" and sts[0]["rlabel"] == "allow-lan6"


def test_the_probe_spec_accepts_an_ipv6_test_client_with_ipv6_destinations():
    base = {"phase": "pre", "iface": "vtnet1_vlan10", "test_ip": TIP6}
    assert P.validate(dict(base, probes=[{"id": "p", "kind": "icmp", "dst": DST6, "expect": "answered"}])) == []
    assert P.validate(dict(base, probes=[{"id": "p", "kind": "icmp", "dst": "198.18.110.61", "expect": "answered"}]))


def test_the_preflight_finds_the_global_ipv6_address(monkeypatch):
    out = ("\tinet6 fe80::200:5eff:fe00:5305%vtnet1_vlan10 prefixlen 64 scopeid 0x9\n"
           "\tinet6 2001:db8:5c:10::7 prefixlen 64\n")
    monkeypatch.setattr(PF, "sh", lambda *a, **k: out)
    assert PF.iface_inet6("vtnet1_vlan10") == "2001:db8:5c:10::7/64"
