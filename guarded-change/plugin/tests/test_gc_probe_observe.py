"""0.1.20 (Beta 2.1): the observe baseline accepts "forwarded, unanswered" (state + egress) - real RT1 evidence of
test-fw-5 - but never a bare timeout, and never with a block in pflog."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import gc_probe as P  # noqa: E402

TIP, SPORT = "198.18.102.196", 27944
EGRESS = ["1796708066.478827 bc:24:11:dd:c5:75 > 00:00:5e:00:01:6e, ethertype IPv4 (0x0800), length 74: "
          "198.18.110.68.32806 > 198.51.100.7.18081: Flags [S], seq 1612657281,"]
STATES = [{"if": "all", "proto": "tcp", "left": "198.51.100.7:18081", "arrow": "<-", "right": f"{TIP}:{SPORT}",
           "st": "CLOSED:SYN_SENT", "rule": 68, "rlabel": "977eb6e3-0ee7-4261-bea8-8b2f8b6f094e",
           "origif": "vtnet1_vlan10"}]


def rec(expect, states=STATES, result="timeout"):
    return {"probe": {"id": "tcp-route", "kind": "tcp", "dst": "198.51.100.7", "port": 18081, "expect": expect},
            "client": {"result": result, "sport": SPORT, "src": TIP}, "states": states,
            "t0": 1796708066.4, "t1": 1796708069.5, "rules": {}, "counter_delta": {}}


TRACE = [{"sport": SPORT, "dir": "out_of_jail"}, {"sport": SPORT, "dir": "out_of_jail"}]


def classify(r, egress=EGRESS, pflog=()):
    lines = {"pflog": list(pflog), "egress-vtnet0": list(egress)}
    return P.classify(r, lines, TRACE, "vtnet1_vlan10", set(), True)


def test_observe_forwarded_unanswered_is_a_conclusive_baseline():
    c = classify(rec("observe"))
    assert c["verdict"] == "PASS" and c["observed"] == "forwarded"
    assert any("forwarded via vtnet0" in x for x in c["reasons"])


def test_observe_bare_timeout_stays_inconclusive():
    assert classify(rec("observe", states=[]), egress=[])["verdict"] == "INCONCLUSIVE"
    assert classify(rec("observe"), egress=[])["verdict"] == "INCONCLUSIVE"       # state but not forwarded
    assert classify(rec("observe", states=[]))["verdict"] == "INCONCLUSIVE"       # egress without our state


def test_observe_with_a_block_in_pflog_is_not_forwarded():
    pl = [f"1796708066.4 rule 12/0(match): block in on vtnet1_vlan10: {TIP}.{SPORT} > 198.51.100.7.18081: S"]
    assert classify(rec("observe"), pflog=pl)["observed"] != "forwarded"


def test_an_explicit_drop_expectation_still_needs_firewall_evidence():
    c = classify(rec("drop"))
    assert c["verdict"] == "INCONCLUSIVE"
    assert "a timeout/refusal alone is not evidence of a block" in c["reasons"]


def test_a_logged_pass_out_on_the_tunnel_is_still_forwarded():
    """0.1.21: real line of test-fw-6 (WireGuard instance without the peer yet): the outbound pass rule logs."""
    pl = [f"1796709739.334169 rule 60/0(match): pass out on wg0: {TIP}.{SPORT} > 198.51.100.7.18081: Flags [S], seq 1"]
    c = classify(rec("observe"), pflog=pl)
    assert c["verdict"] == "PASS" and c["observed"] == "forwarded"


ARP_ASK = ["1796708066.6 bc:24:11:dd:c5:76 > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), length 42: "
           "Request who-has 198.51.100.7 tell 198.51.100.1, length 28"]


def test_observe_in_a_connected_network_accepts_an_unanswered_arp_request():
    """0.1.29 (B5.5): a VIP that does not exist yet - the firewall asks for it by ARP, nobody answers."""
    c = classify(rec("observe"), egress=ARP_ASK)
    assert c["verdict"] == "PASS" and c["observed"] == "forwarded"
    assert any("ARP request for the destination unanswered" in x for x in c["reasons"])


def test_an_arp_request_without_our_state_or_with_a_block_is_not_forwarded():
    assert classify(rec("observe", states=[]), egress=ARP_ASK)["verdict"] == "INCONCLUSIVE"
    pl = [f"1796708066.4 rule 12/0(match): block in on vtnet1_vlan10: {TIP}.{SPORT} > 198.51.100.7.18081: S"]
    assert classify(rec("observe"), egress=ARP_ASK, pflog=pl)["observed"] != "forwarded"


# ------------------------------------------------------------------ 0.1.42: "no route" at the firewall itself (IPv6 RG2)

def _v6_rec(unreach_from="2001:db8:5c:10::7", code=0, states=None):
    st = [{"if": "all", "proto": "ipv6-icmp", "left": "2001:db8:5c:99::1[128]", "arrow": "<-", "right": "2001:db8:5c:10::195[29767]",
           "st": "NO_TRAFFIC:NO_TRAFFIC", "rule": 75, "rlabel": "23036421-4d06-430d-bdbd-ac691b1f7b3d", "origif": "vtnet1_vlan10"}]
    return {"probe": {"id": "icmp6-99", "kind": "icmp", "dst": "2001:db8:5c:99::1", "expect": "observe"},
            "client": {"result": "unreachable", "sport": 29767, "src": "2001:db8:5c:10::195", "icmp_unreach": {"code": code, "from": unreach_from}},
            "states": st if states is None else states, "t0": 1796830441.2, "t1": 1796830441.3, "rules": {}, "counter_delta": {}}


def test_observe_no_route_at_the_firewall_is_a_conclusive_baseline():
    """Real RG2 pre-test of test-fw-6: no IPv6 route yet - the firewall passed the echo and answered "no route" itself."""
    trace = [{"sport": 29767, "dir": "out_of_jail"}]
    c = P.classify(_v6_rec(), {"pflog": [], "egress-vtnet0": []}, trace, "vtnet1_vlan10", {"2001:db8:5c:10::7"}, True)
    assert c["verdict"] == "PASS" and c["observed"] == "no_route", c["reasons"]


def test_no_route_needs_the_firewall_as_sender_its_state_and_no_egress():
    trace = [{"sport": 29767, "dir": "out_of_jail"}]
    locals_ = {"2001:db8:5c:10::7"}
    assert P.classify(_v6_rec(unreach_from="2001:db8:5c:30::2"), {"pflog": []}, trace, "vtnet1_vlan10", locals_, True)["verdict"] != "PASS"
    assert P.classify(_v6_rec(code=3), {"pflog": []}, trace, "vtnet1_vlan10", locals_, True)["verdict"] != "PASS"   # address unreachable
    assert P.classify(_v6_rec(states=[]), {"pflog": []}, trace, "vtnet1_vlan10", locals_, True)["verdict"] != "PASS"
    eg = ["1796830441.25 x > y, ethertype IPv6 (0x86dd), length 70: 2001:db8:5c:10::195 > 2001:db8:5c:99::1: ICMP6, echo request, id 29767, seq 1"]
    assert P.classify(_v6_rec(), {"pflog": [], "egress-vtnet0": eg}, trace, "vtnet1_vlan10", locals_, True)["observed"] != "no_route"
