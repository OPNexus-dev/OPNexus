"""0.1.41: behaviour evidence of OUTBOUND rules - the inbound rule of the source interface passes the flow (an inbound
state exists), the changed outbound rule decides on the egress interface."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import gc_probe as P  # noqa: E402

TIP, SPORT = "198.18.102.196", 27944
MINE = "a9693855-6195-4b57-8dfe-17385b29ecaf"
LAN_RULE = "977eb6e3-0ee7-4261-bea8-8b2f8b6f094e"
INBOUND = {"if": "all", "proto": "tcp", "left": "198.18.110.61:18087", "arrow": "<-", "right": f"{TIP}:{SPORT}",
           "st": "CLOSED:SYN_SENT", "rule": 90, "rlabel": LAN_RULE, "origif": "vtnet1_vlan10"}
OUTBOUND = {"if": "all", "proto": "tcp", "left": f"198.18.110.69:61001 ({TIP}:{SPORT})", "arrow": "->",
            "right": "198.18.110.61:18087", "st": "SYN_SENT:CLOSED", "rule": 70, "rlabel": MINE, "origif": "vtnet0"}
RULES = {70: {"label": MINE, "action": "block", "text": "block drop out log quick on vtnet0 inet proto tcp from any to "
              "198.18.110.61 port = 18087", "packets": 2},
         90: {"label": LAN_RULE, "action": "pass", "text": "pass in quick on vtnet1_vlan10 inet all", "packets": 9}}
TRACE = [{"sport": SPORT, "dir": "out_of_jail"}, {"sport": SPORT, "dir": "out_of_jail"}]
EGRESS = ["1796708066.478827 bc:24:11:dd:c5:75 > 00:00:5e:00:01:6e, ethertype IPv4 (0x0800), length 74: "
          "198.18.110.69.61001 > 198.18.110.61.18087: Flags [S], seq 1612657281,"]


def rec(expect, states, rules=RULES, counter=None, result="timeout"):
    return {"probe": {"id": "t", "kind": "tcp", "dst": "198.18.110.61", "port": 18087, "expect": expect,
                      "expect_rule": MINE},
            "client": {"result": result, "sport": SPORT, "src": TIP}, "states": states,
            "t0": 1796708066.4, "t1": 1796708069.5, "rules": rules, "counter_delta": counter or {}}


def classify(r, egress=()):
    return P.classify(r, {"pflog": [], "egress-vtnet0": list(egress)}, TRACE, "vtnet1_vlan10", set(), True)


def test_blocked_on_the_way_out_by_the_expected_rule_is_evidence():
    c = classify(rec("drop", [INBOUND], counter={70: 2}))
    assert c["verdict"] == "PASS", c["reasons"]


def test_an_outbound_block_needs_the_counter_of_the_expected_rule():
    assert classify(rec("drop", [INBOUND], counter={}))["verdict"] == "INCONCLUSIVE"
    assert classify(rec("drop", [INBOUND], counter={70: 5}))["verdict"] == "INCONCLUSIVE"   # other traffic on it


def test_an_outbound_block_with_an_egress_packet_or_outbound_state_is_no_evidence():
    assert classify(rec("drop", [INBOUND], counter={70: 2}), egress=EGRESS)["verdict"] == "INCONCLUSIVE"
    other_out = dict(OUTBOUND, rlabel="fae559338f65e11c53669fc3642c93c2")
    assert classify(rec("drop", [INBOUND, other_out], counter={70: 2}))["verdict"] == "INCONCLUSIVE"


def test_an_inbound_rule_still_needs_no_state_at_all():
    rules = {70: dict(RULES[70], text="block drop in log quick on vtnet1_vlan10 inet proto tcp from any to any")}
    assert classify(rec("drop", [INBOUND], rules=rules, counter={70: 2}))["verdict"] == "INCONCLUSIVE"


def test_passed_by_an_outbound_rule_counts_its_outbound_state():
    rules = {70: dict(RULES[70], action="pass", text="pass out quick on vtnet0 inet proto tcp from any to any")}
    c = classify(rec("passed", [INBOUND, OUTBOUND], rules=rules), egress=EGRESS)
    assert c["verdict"] == "PASS", c["reasons"]
    c = classify(rec("answered", [INBOUND, OUTBOUND], rules=rules, result="answered"), egress=EGRESS)
    assert c["verdict"] == "PASS", c["reasons"]
