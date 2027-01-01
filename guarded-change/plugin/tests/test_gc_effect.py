"""Local unit tests of the effect proof (no firewall needed): python3 -m pytest guarded-change/plugin/tests"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_effect as E  # noqa: E402

DEVS = {"lan": "vtnet1_vlan10", "wan": "vtnet0"}
U = "07c77881-1a04-4929-8003-c0b581cbf43f"
BLOCK = f'block drop in log quick on vtnet1_vlan10 inet proto tcp from 198.18.102.0/24 to 198.18.110.61 port = 18087 label "{U}"'
PASS = f'pass in log quick on vtnet1_vlan10 inet proto tcp from 198.18.102.0/24 to 198.18.110.61 port = 18085 flags S/SA keep state label "{U}"'
RULE = {"enabled": "1", "quick": "1", "interface": "lan", "direction": "in", "ipprotocol": "inet", "protocol": "TCP",
        "source_net": "198.18.102.0/24", "destination_net": "198.18.110.61", "log": "1", "statetype": "keep"}


def cfg(*uuids):
    return [{"uuid": u, "sort_order": f"400000.{i:07d}", "interface": "lan", "enabled": "1", "floating": "0", "direction": "in"}
            for i, u in enumerate(uuids)]


def test_block_rule_matches_its_active_representation():
    exp = E.expected(dict(RULE, action="block", destination_port="18087"), "vtnet1_vlan10", DEVS)
    r = E.active_proof(U, exp, cfg(U), BLOCK, "lan")
    assert r["ok"] and r["fields_ok"] and r["order_ok"]


def test_pass_rule_needs_keep_state_and_flags():
    exp = E.expected(dict(RULE, action="pass", destination_port="18085"), "vtnet1_vlan10", DEVS)
    assert E.active_proof(U, exp, cfg(U), PASS, "lan")["ok"]
    no_state = PASS.replace(" flags S/SA keep state", "")
    r = E.active_proof(U, exp, cfg(U), no_state, "lan")
    assert not r["ok"] and "state" in r["field_differences"][0]


@pytest.mark.parametrize("field, value, key", [("destination_port", "18089", "dport"), ("action", "pass", "action"),
                                               ("source_net", "198.18.103.0/24", "src"), ("log", "0", "log")])
def test_a_wrong_active_rule_is_detected(field, value, key):
    exp = E.expected({**RULE, "action": "block", "destination_port": "18087", field: value}, "vtnet1_vlan10", DEVS)
    r = E.active_proof(U, exp, cfg(U), BLOCK, "lan")
    assert not r["ok"] and key in r["field_differences"][0]


def test_saved_but_not_loaded_is_not_proven():
    exp = E.expected(dict(RULE, action="block", destination_port="18087"), "vtnet1_vlan10", DEVS)
    r = E.active_proof(U, exp, cfg(U), "pass in quick on vtnet1_vlan10 all label \"other\"", "lan")
    assert not r["ok"] and r["reason"] == "rule not in the loaded ruleset"


def test_disabled_rule_must_be_absent():
    exp = E.expected(dict(RULE, action="block", destination_port="18087", enabled="0"), "vtnet1_vlan10", DEVS)
    assert not E.active_proof(U, exp, cfg(U), BLOCK, "lan")["ok"]
    assert E.active_proof(U, exp, cfg(U), "", "lan")["ok"]


def test_order_against_the_configuration_neighbours():
    a, b = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
    pa = f'pass in quick on vtnet1_vlan10 inet from any to any keep state label "{a}"'
    pb = f'pass in quick on vtnet1_vlan10 inet from any to any keep state label "{b}"'
    exp = E.expected(dict(RULE, action="block", destination_port="18087"), "vtnet1_vlan10", DEVS)
    good = "\n".join([pa, BLOCK, pb])
    wrong = "\n".join([pa, pb, BLOCK])
    assert E.active_proof(U, exp, cfg(a, U, b), good, "lan")["order_ok"]
    r = E.active_proof(U, exp, cfg(a, U, b), wrong, "lan")
    assert not r["ok"] and not r["order_ok"] and r["order"]["successor"] == b


def test_unprovable_changes_are_refused_up_front():
    with pytest.raises(E.NotProvable):
        E.provable_change("add", None, dict(RULE, action="pass", destination_port="http_ports"), "vtnet1_vlan10", DEVS)
    with pytest.raises(E.NotProvable):
        E.provable_change("set", dict(RULE, action="pass"), {"tos": "0x10"}, "vtnet1_vlan10", DEVS)
    E.provable_change("set", dict(RULE, action="pass", destination_port="18088"), {"destination_port": "18089"},
                      "vtnet1_vlan10", DEVS)
    E.provable_change("set", dict(RULE, action="pass"), {"description": "x"}, "vtnet1_vlan10", DEVS)


def test_saved_check_protocol_case():
    # live finding 2026-12-14: a rule sent by OPNexus with "tcp" is stored by OPNsense as "TCP" - not a difference
    ok, d = E.saved_check("add", {"protocol": "tcp"}, dict(RULE, protocol="TCP"))
    assert ok and not d
    ok, d = E.saved_check("set", {"protocol": "udp"}, dict(RULE, protocol="TCP"))
    assert not ok and "protocol" in d


def test_saved_check():
    ok, d = E.saved_check("set", {"destination_port": "18089"}, dict(RULE, destination_port="18089"))
    assert ok and not d
    ok, d = E.saved_check("set", {"destination_port": "18089"}, dict(RULE, destination_port="18088"))
    assert not ok and "destination_port" in d
    ok, _ = E.saved_check("add", {"description": "SCALPHA T"}, dict(RULE, description="SCALPHA T [gc:1234abcd]"))
    assert ok


def test_interface_networks_and_aliases():
    exp = E.expected(dict(RULE, action="block", source_net="lan", destination_net="srv_alias", destination_port="22"),
                     "vtnet1_vlan10", DEVS)
    assert exp["src"] == "(vtnet1_vlan10:network)" and exp["dst"] == "<srv_alias>" and exp["dport"] == "= 22"


def test_equal_sequence_follows_opnsense_order_not_config_position():
    """R6-03 (soak r6 cycle 0, test-fw-3): two rules on one interface with the same sequence share sort_order; OPNsense
    registers them in sortedBy(['sequence']) order (tie broken by uuid), which can differ from the config position.
    The proof must use that order (pf_pos/priority from `gc_rules.php list`), else a correct change is 'not proven'."""
    e, c = "edaf2ec0-a7ac-45d0-b01f-3479f2473bac", "cff96d82-13f5-41c7-98aa-ba81f7d44aca"
    exp = E.expected(dict(RULE, action="pass", destination_port="18089"), "vtnet1_vlan10", DEVS)
    mine = f'pass in log quick on vtnet1_vlan10 inet proto tcp from 198.18.102.0/24 to 198.18.110.61 port = 18089 flags S/SA keep state label "{c}"'
    other = f'pass in log quick on vtnet1_vlan10 inet proto tcp from 198.18.102.0/24 to 198.18.110.61 port = 18088 flags S/SA keep state label "{e}"'
    pf = "\n".join([mine, other])                                    # what pf really loaded (uuid order)
    base = {"interface": "lan", "enabled": "1", "floating": "", "direction": "in", "sort_order": "400000.0000052", "sequence": "52"}
    cfg_pos_order = [dict(base, uuid=e), dict(base, uuid=c)]         # config position: e first
    with_pf_pos = [dict(base, uuid=e, pf_pos=1, priority=400000), dict(base, uuid=c, pf_pos=0, priority=400000)]
    assert not E.active_proof(c, exp, cfg_pos_order, pf, "lan")["order_ok"]   # the 0.1.8 false negative
    r = E.active_proof(c, exp, with_pf_pos, pf, "lan")
    assert r["ok"] and r["order_ok"] and r["order"]["successor"] == e
    # a genuinely wrong position is still caught with pf_pos
    assert not E.active_proof(c, exp, with_pf_pos, "\n".join([other, mine]), "lan")["order_ok"]


def test_priority_groups_come_before_position():
    a, b = "aaaaaaaa-0000-0000-0000-000000000000", "bbbbbbbb-0000-0000-0000-000000000000"
    exp = E.expected(dict(RULE, action="block", destination_port="18087"), "vtnet1_vlan10", DEVS)
    pa = f'pass in quick on vtnet1_vlan10 inet from any to any keep state label "{a}"'
    base = {"interface": "lan", "enabled": "1", "floating": "0", "direction": "in"}
    rules = [dict(base, uuid=U, pf_pos=0, priority=400000), dict(base, uuid=a, pf_pos=1, priority=300000)]
    assert E.active_proof(U, exp, rules, "\n".join([pa, BLOCK]), "lan")["order_ok"]
    assert not E.active_proof(U, exp, rules, "\n".join([BLOCK, pa]), "lan")["order_ok"]


# ------------------------------------------------------------------ 0.1.10 (review R6R-08): real pfctl output

import json as _json  # noqa: E402

_FIXDIR = os.path.join(os.path.dirname(__file__), "fixtures")
FIXES = {v: _json.load(open(os.path.join(_FIXDIR, f"pf_{v.replace('.', '_')}.json"))) for v in ("26.7.10", "26.7.10p2", "26.7.11p3")}
FIX = FIXES["26.7.10"]
E.SERVICES.update({"https": 443, "http": 80, "domain": 53, "ntp": 123, "ssh": 22, "mdns": 5353})


@pytest.mark.parametrize("ver, name", [(v, n) for v in FIXES for n in sorted(FIXES[v]["cases"])])
def test_every_real_pfctl_form_is_proven_for_its_own_rule(ver, name):
    """Each fixture: a rule created on a lab firewall (26.7.10: test-fw-3, 26.7.10p2 and 26.7.11p3: test-fw-5) and the lines
    `pfctl -sr` really printed for it."""
    FIX = FIXES[ver]
    case = FIX["cases"][name]
    rule, lines = case["rule"], case["pf_lines"]
    exp = E.expected(rule, FIX["devs"][rule["interface"]], FIX["devs"])
    parsed = [E.parse(l) for l in lines]
    assert all(parsed), (name, lines)
    assert all(not d for d in E.compare_lines(exp, parsed)), (name, E.compare_lines(exp, parsed))


@pytest.mark.parametrize("name, field, value", [
    ("c01_tcp_443_log", "destination_port", "8443"), ("c01_tcp_443_log", "log", "0"),
    ("c02_tcpudp_53", "protocol", "TCP"), ("c04_alias_dst", "destination_net", "OTHER_ALIAS"),
    ("c05_port_range", "destination_port", "18100-18111"), ("c06_block_neg_dst", "destination_not", "0"),
    ("c08_reject_22_log", "action", "block"), ("c09_udp_sport", "source_port", "5354"),
    ("c03_any_any_noquick", "quick", "1"), ("c12_block_any_dst_net", "destination_net", "192.0.2.0/27"),
    ("c13_tcp_80_neg_src_alias", "source_not", "0"), ("c11_lanip_dst", "destination_net", "lan")])
@pytest.mark.parametrize("ver", sorted(FIXES))
def test_a_real_line_does_not_prove_a_different_rule(ver, name, field, value):
    FIX = FIXES[ver]
    case = FIX["cases"][name]
    rule = dict(case["rule"], **{field: value})
    exp = E.expected(rule, FIX["devs"][rule["interface"]], FIX["devs"])
    parsed = [E.parse(l) for l in case["pf_lines"]]
    assert any(E.compare_lines(exp, parsed)), (name, field)


def test_tcp_udp_needs_both_lines():
    case = FIX["cases"]["c02_tcpudp_53"]
    exp = E.expected(case["rule"], "vtnet1_vlan10", FIX["devs"])
    only_tcp = [E.parse(case["pf_lines"][0])]
    assert any(E.compare_lines(exp, only_tcp))


def test_table_count_and_service_names_are_normalised():
    p = E.parse('pass in quick on vtnet1_vlan10 inet proto tcp from <GC_CLIENTS:2> to 198.18.110.61 port = https '
                'flags S/SA keep state label "x"')
    assert p["src"] == "<GC_CLIENTS>" and p["dport"] == "= 443"


@pytest.mark.parametrize("field, value", [("interfacenot", "1"), ("direction", "both"), ("interface", "lan,grp_x")])
def test_forms_the_parser_cannot_read_are_refused_at_arm(field, value):
    with pytest.raises(E.NotProvable):
        E.expected(dict(RULE, action="pass", destination_port="18085", **{field: value}), "vtnet1_vlan10", DEVS)


# ------------------------------------------------------------------ 0.1.41: floating and outbound rules

FLOATS = {v: _json.load(open(os.path.join(_FIXDIR, f"pf_{v.replace('.', '_')}_floating.json"))) for v in ("26.7.10p2", "26.7.11p3")}
FLOAT = FLOATS["26.7.10p2"]


@pytest.mark.parametrize("ver, name", [(v, n) for v in FLOATS for n in sorted(FLOATS[v]["cases"])])
def test_every_real_floating_or_outbound_form_is_proven(ver, name):
    """test-fw-6, 26.7.10p2: floating rules (no interface = no `on`, several = one line per interface), direction
    any (no in/out), single-interface outbound rules, and the automatic `reply-to` of pass rules on the WAN."""
    FLOAT = FLOATS[ver]
    case = FLOAT["cases"][name]
    exp = E.expected(case["rule"], None, FLOAT["devs"])
    parsed = [E.parse(l) for l in case["pf_lines"]]
    assert all(parsed), (name, case["pf_lines"])
    assert all(not d for d in E.compare_lines(exp, parsed)), (name, E.compare_lines(exp, parsed))


@pytest.mark.parametrize("name, field, value", [
    ("f01_float_any_in_block_log", "interface", "lan"),         # floating -> single interface: `on` appears
    ("f01_float_any_in_block_log", "direction", "out"),
    ("f02_float_lanwan_any_block", "direction", "in"),          # any -> in: pf prints `in`
    ("f02_float_lanwan_any_block", "interface", "lan"),         # one line missing / one too many
    ("f03_wan_out_block_log", "direction", "in"),
    ("f03_wan_out_block_log", "interface", "lan"),
    ("f05_float_any_out_pass_noquick", "quick", "1"),
    ("f06_float_lanwan_in_pass_tcpudp", "interface", "lan"),
    ("f07_float_any_any_block_noproto", "interface", "wan"),
    ("f08_wan_out_block_inet6", "destination_port", "80"),
    ("f10_float_lanwan_out_pass_icmp", "interface", "wan,lan,opt9"),
])
def test_a_real_floating_line_does_not_prove_a_different_rule(name, field, value):
    devs = dict(FLOAT["devs"], opt9="vtnet9")
    case = FLOAT["cases"][name]
    exp = E.expected(dict(case["rule"], **{field: value}), None, devs)
    parsed = [E.parse(l) for l in case["pf_lines"]]
    assert any(E.compare_lines(exp, parsed)), (name, field)


def test_floating_rules_are_ordered_among_floating_rules():
    """Floating rules (priority 200000) are loaded before all interface rules and ordered among themselves; an
    interface rule with a smaller sequence is NOT a neighbour of a floating rule."""
    case = FLOAT["cases"]["f01_float_any_in_block_log"]
    me = case["pf_lines"][0].rsplit('label "', 1)[1].rstrip('"')
    a, b, c = ("aaaaaaaa-0000-0000-0000-00000000000%d" % i for i in (1, 2, 3))
    fa = f'pass quick inet from any to 192.0.2.99 keep state label "{a}"'
    ib = f'pass in quick on vtnet1_vlan10 inet from any to any keep state label "{b}"'
    fc = f'block drop quick on vtnet1_vlan10 inet from any to 192.0.2.98 label "{c}"'
    rules = [{"uuid": a, "interface": "", "enabled": "1", "pf_pos": 0, "priority": 200000},
             {"uuid": b, "interface": "lan", "enabled": "1", "pf_pos": 1, "priority": 400000},
             {"uuid": me, "interface": "", "enabled": "1", "pf_pos": 2, "priority": 200000},
             {"uuid": c, "interface": "lan,wan", "enabled": "1", "pf_pos": 3, "priority": 200000}]
    exp = E.expected(case["rule"], None, FLOAT["devs"])
    good = "\n".join([fa, case["pf_lines"][0], fc, ib])
    r = E.active_proof(me, exp, rules, good, "")
    assert r["ok"], r
    assert r["order"]["predecessor"] == a and r["order"]["successor"] == c
    bad = "\n".join([fa, fc, case["pf_lines"][0], ib])
    assert not E.active_proof(me, exp, rules, bad, "")["order_ok"]


def test_outbound_rule_is_ordered_with_inbound_rules_of_its_interface():
    case = FLOAT["cases"]["f03_wan_out_block_log"]
    me = case["pf_lines"][0].rsplit('label "', 1)[1].rstrip('"')
    a = "aaaaaaaa-0000-0000-0000-000000000009"
    wa = f'pass in quick on vtnet0 reply-to (vtnet0 198.18.110.1) inet proto tcp from any to (vtnet0) port = 443 flags S/SA keep state label "{a}"'
    rules = [{"uuid": me, "interface": "wan", "direction": "out", "enabled": "1", "pf_pos": 0, "priority": 400000},
             {"uuid": a, "interface": "wan", "direction": "in", "enabled": "1", "pf_pos": 1, "priority": 400000}]
    exp = E.expected(case["rule"], None, FLOAT["devs"])
    assert E.active_proof(me, exp, rules, "\n".join([case["pf_lines"][0], wa]), "wan")["ok"]
    assert not E.active_proof(me, exp, rules, "\n".join([wa, case["pf_lines"][0]]), "wan")["order_ok"]


def test_expected_describes_interfaces_and_direction():
    exp = E.expected(FLOAT["cases"]["f02_float_lanwan_any_block"]["rule"], None, FLOAT["devs"])
    assert exp["ifaces"] == ["vtnet1_vlan10", "vtnet0"] and exp["dir"] is None and exp["floating"] and exp["iface"] is None
    exp = E.expected(FLOAT["cases"]["f01_float_any_in_block_log"]["rule"], None, FLOAT["devs"])
    assert exp["ifaces"] is None and exp["dir"] == "in" and exp["floating"]
    exp = E.expected(FLOAT["cases"]["f03_wan_out_block_log"]["rule"], None, FLOAT["devs"])
    assert exp["ifaces"] == ["vtnet0"] and exp["iface"] == "vtnet0" and exp["dir"] == "out" and not exp["floating"]
