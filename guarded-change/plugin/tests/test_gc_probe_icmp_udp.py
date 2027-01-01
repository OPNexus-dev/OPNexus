"""0.1.28 (B5.7): ICMP echo and plain UDP probes - validation and evidence (tcpdump/pf formats of FreeBSD 14 / pf)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import gc_client as CL  # noqa: E402
import gc_probe as P  # noqa: E402

TIP, DST, ID, PORT = "198.18.102.195", "198.18.110.61", 4242, 51001
LABEL = "5f0a3c1e-1111-4222-8333-944455556666"
RULES = {12: {"label": LABEL, "action": "block", "packets": 3}, 70: {"label": "allow-lan", "action": "pass", "packets": 9}}
ICMP_STATE = [{"if": "all", "proto": "icmp", "left": f"{DST}:{ID}", "arrow": "<-", "right": f"{TIP}:{ID}", "st": "0:0",
               "rule": 70, "rlabel": "allow-lan", "origif": "vtnet1_vlan10"}]
UDP_STATE = [{"if": "all", "proto": "udp", "left": f"{DST}:18081", "arrow": "<-", "right": f"{TIP}:{PORT}",
              "st": "MULTIPLE:SINGLE", "rule": 70, "rlabel": "allow-lan", "origif": "vtnet1_vlan10"}]
# behind outbound NAT pf rewrites the source and the ICMP id: the egress line carries the WAN address and another id
ICMP_EGRESS = ["1796710000.500 bc:24:11:dd:c5:75 > 00:00:5e:00:01:6e, ethertype IPv4 (0x0800), length 56: "
               f"198.18.110.69 > {DST}: ICMP echo request, id 61001, seq 1, length 14"]
UDP_EGRESS = ["1796710000.500 bc:24:11:dd:c5:75 > 00:00:5e:00:01:6e, ethertype IPv4 (0x0800), length 62: "
              f"198.18.110.69.33333 > {DST}.18081: UDP, length 20"]


def rec(kind, expect, result, states, sport, exp_rule=None):
    probe = {"id": f"{kind}-1", "kind": kind, "dst": DST, "expect": expect}
    if kind == "udp":
        probe["port"] = 18081
    if exp_rule:
        probe["expect_rule"] = exp_rule
    return {"probe": probe, "client": {"result": result, "sport": sport, "src": TIP}, "states": states,
            "t0": 1796710000.4, "t1": 1796710003.5, "rules": RULES, "counter_delta": {}}


def classify(r, egress=(), pflog=(), sport=ID):
    trace = [{"sport": sport, "dir": "out_of_jail"}]
    return P.classify(r, {"pflog": list(pflog), "egress-vtnet0": list(egress)}, trace, "vtnet1_vlan10", set(), True)


def test_an_answered_ping_needs_a_floating_state_and_an_egress_packet():
    c = classify(rec("icmp", "answered", "answered", ICMP_STATE, ID), egress=ICMP_EGRESS)
    assert c["verdict"] == "PASS" and c["port"] == 0 and c["kind"] == "icmp"
    assert c["evidence"]["egress"] and c["evidence"]["injected_packets"] == 1
    assert classify(rec("icmp", "answered", "answered", ICMP_STATE, ID))["verdict"] == "INCONCLUSIVE"   # no egress seen


def test_a_dropped_ping_is_proven_by_the_block_line_of_the_expected_rule():
    pl = [f"1796710000.45 rule 12/0(match): block in on vtnet1_vlan10: {TIP} > {DST}: ICMP echo request, id {ID}, seq 1, length 14"]
    c = classify(rec("icmp", "drop", "timeout", [], ID, exp_rule=LABEL), pflog=pl)
    assert c["verdict"] == "PASS", c["reasons"]
    assert c["evidence"]["pflog"] == pl


def test_the_block_line_of_another_ping_does_not_count():
    pl = [f"1796710000.45 rule 12/0(match): block in on vtnet1_vlan10: {TIP} > {DST}: ICMP echo request, id {ID + 1}, seq 1, length 14"]
    assert classify(rec("icmp", "drop", "timeout", [], ID, exp_rule=LABEL), pflog=pl)["verdict"] == "INCONCLUSIVE"


def test_udp_answered_and_rejected():
    assert classify(rec("udp", "answered", "answered", UDP_STATE, PORT), egress=UDP_EGRESS, sport=PORT)["verdict"] == "PASS"
    pl = [f"1796710000.45 rule 12/0(match): block in on vtnet1_vlan10: {TIP}.{PORT} > {DST}.18081: UDP, length 20"]
    c = classify(rec("udp", "reject", "refused", [], PORT, exp_rule=LABEL), pflog=pl, sport=PORT)
    assert c["verdict"] == "PASS" and c["port"] == 18081, c["reasons"]
    # an answer where a block was expected is a failure, as for TCP
    assert classify(rec("udp", "drop", "answered", UDP_STATE, PORT), egress=UDP_EGRESS, sport=PORT)["verdict"] == "FAIL"


def test_icmp_and_udp_probes_are_validated():
    base = {"phase": "pre", "iface": "vtnet1_vlan10", "test_ip": TIP}
    ok = [{"id": "p1", "kind": "icmp", "dst": DST, "expect": "answered"},
          {"id": "p2", "kind": "udp", "dst": DST, "port": 18081, "expect": "drop"},
          {"id": "p3", "kind": "udp", "dst": DST, "port": 53, "mode": "any", "expect": "answered"}]
    assert P.validate(dict(base, probes=ok)) == []
    for bad in ({"id": "b1", "kind": "icmp", "dst": DST, "port": 7, "expect": "answered"},
                {"id": "b2", "kind": "udp", "dst": DST, "expect": "answered"},
                {"id": "b3", "kind": "udp", "dst": DST, "port": 18081, "mode": "connect", "expect": "answered"},
                {"id": "b4", "kind": "sctp", "dst": DST, "port": 1, "expect": "answered"}):
        assert P.validate(dict(base, probes=[bad])), bad


def test_the_icmp_checksum_is_the_internet_checksum():
    # RFC 1071 example words 0x0001 0xf203 0xf4f5 0xf6f7 -> sum 0xddf2 (folded), checksum = ~sum = 0x220d
    assert CL._csum(bytes.fromhex("0001f203f4f5f6f7")) == 0x220D
    hdr = bytes.fromhex("0800000010920001") + b"SC-ICMP abcdef"
    full = hdr[:2] + CL._csum(hdr).to_bytes(2, "big") + hdr[4:]
    assert CL._csum(full) == 0                                      # a packet with its checksum sums to zero
