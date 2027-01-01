"""0.1.14 (Beta 1.2): shadow check - real rulesets of test-fw-3/-5 and the fresh-install lines of r7 (report r7 6.1)."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_effect as E  # noqa: E402
import gc_shadow as SH  # noqa: E402

FX = json.load(open(os.path.join(os.path.dirname(__file__), "fixtures", "pf_full_rulesets.json")))
E.SERVICES.update({"https": 443, "http": 80, "ssh": 22, "domain": 53, "ntp": 123, "dhcpv6-client": 546,
                   "dhcpv6-server": 547})
DEVS = {"lan": "vtnet1_vlan10", "wan": "vtnet0"}
# MVC rules as `gc_rules.php list` reports them (uuid, priority, sequence) - the uuids are the labels in the fixtures
CFG = {
    "fw3": [{"uuid": "f383a738-ca84-4e63-a7d1-17eaece65556", "priority": 400000, "sequence": "50"},
            {"uuid": "a0c8c9a5-0ee0-49ad-8f50-732361d824c9", "priority": 400000, "sequence": "51"},
            {"uuid": "07015ed4-388d-451c-bdfc-a9c4786500f4", "priority": 400000, "sequence": "52"}],
    "fw5": [{"uuid": "311d8b6f-9381-447c-a020-a352d0ed567c", "priority": 400000, "sequence": "50"},
            {"uuid": "f2fbc9e3-6668-4ea6-b738-f99f850a4613", "priority": 400000, "sequence": "51"},
            {"uuid": "d27c78e8-e918-4a0c-8262-e48eb5971e81", "priority": 400000, "sequence": "52"},
            {"uuid": "977eb6e3-0ee7-4261-bea8-8b2f8b6f094e", "priority": 400000, "sequence": "1000"},
            {"uuid": "23036421-4d06-430d-bdbd-ac691b1f7b3d", "priority": 400000, "sequence": "1011"},
            {"uuid": "8ddcac65-029a-496c-bea3-56c60fab48fe", "priority": 400000, "sequence": "2000"}],
}
BASE = {"enabled": "1", "quick": "1", "interface": "lan", "direction": "in", "ipprotocol": "inet", "protocol": "TCP",
        "source_net": "198.18.102.0/24", "destination_net": "198.18.110.61", "statetype": "keep", "log": "1"}


def ctx(fw):
    return SH.parse_ifconfig(FX[fw]["ifconfig"])


def check(fw, rule, lines=None, cfg=None, own=None):
    lines = list(lines if lines is not None else FX[fw]["pf"])
    exp = E.expected(dict(BASE, **rule), "vtnet1_vlan10", DEVS)
    earlier, later, pos = SH.predicted_position(rule.get("sequence", "45"), cfg if cfg is not None else CFG[fw], lines,
                                                exclude=own)
    assert earlier is not None, pos
    return SH.find(SH.rule_from_expected(exp), lines, earlier, later, ctx(fw), own_label=own), pos


def test_every_pass_and_block_line_of_both_real_rulesets_is_read():
    for fw in ("fw3", "fw5"):
        for line in FX[fw]["pf"]:
            p = SH.parse_any(line)
            if line.startswith(("pass", "block")):
                assert p is not None, line
            else:
                assert p is None, line


def test_the_interface_context_comes_from_ifconfig():
    c = ctx("fw5")
    assert c["networks"]["vtnet1_vlan10"] == "198.18.102.0/24" and "vlan" in c["groups"]["vtnet1_vlan10"]
    assert c["addresses"]["vtnet0"] == ["198.18.110.68"]


@pytest.mark.parametrize("fw", ["fw3", "fw5"])
@pytest.mark.parametrize("rule", [
    {"action": "block", "destination_port": "18087"}, {"action": "pass", "destination_port": "18085"},
    {"action": "reject", "destination_port": "22"}, {"action": "block", "destination_port": "18081", "sequence": "10"},
    {"action": "pass", "protocol": "TCP/UDP", "destination_port": "53"},
    {"action": "pass", "protocol": "any", "source_net": "any", "destination_net": "any", "quick": "0"},
    {"action": "pass", "protocol": "UDP", "source_net": "lan", "destination_net": "192.0.2.14", "destination_port": "123"},
    {"action": "block", "protocol": "any", "destination_net": "192.0.2.0/28", "sequence": "60"}])
def test_no_false_shadow_on_the_real_rulesets(fw, rule):
    res, _ = check(fw, rule)
    assert res["shadow"] is None, res


def test_fresh_install_default_allow_lan_with_sequence_1_shadows_a_block_rule():
    lines = list(FX["fw5"]["pf"])
    lines.remove(next(l for l in lines if "977eb6e3" in l))              # the default rule moves to sequence 1
    first_mvc = next(i for i, l in enumerate(lines) if "311d8b6f" in l)
    lines.insert(first_mvc, FX["fresh_install_lines"]["default_allow_lan"])
    cfg = [dict(r, sequence="1") if r["uuid"].startswith("977eb6e3") else r for r in CFG["fw5"]]
    res, pos = check("fw5", {"action": "block", "destination_port": "18087"}, lines, cfg)
    sh = res["shadow"]
    assert sh and sh["label"].startswith("977eb6e3") and sh["position"] == "earlier" and sh["decision"] == "pass"
    assert pos["after_rule"].startswith("977eb6e3")
    name = SH.describe(sh, {sh["label"]: {"description": "Default allow LAN to any rule", "sequence": "1",
                                          "interface": "lan"}})
    assert "Default allow LAN to any rule" in name and "sequence 1" in name


def test_a_floating_allow_all_shadows_every_block_rule():
    lines = list(FX["fw5"]["pf"])
    lines.insert(next(i for i, l in enumerate(lines) if "311d8b6f" in l), FX["fresh_install_lines"]["floating_allow_all"])
    cfg = CFG["fw5"] + [{"uuid": "9773c3d9-b7d6-4083-b2f5-2eada9b62970", "priority": 200000, "sequence": "111"}]
    res, _ = check("fw5", {"action": "block", "destination_port": "18087", "sequence": "45"}, lines, cfg)
    assert res["shadow"]["label"].startswith("9773c3d9")
    assert "floating" in SH.describe(res["shadow"], {res["shadow"]["label"]: {"description": "Allow ALL",
                                                                             "sequence": "111", "interface": ""}})


def test_the_same_decision_before_is_no_shadow():
    lines = list(FX["fw5"]["pf"])
    lines.insert(next(i for i, l in enumerate(lines) if "311d8b6f" in l), FX["fresh_install_lines"]["floating_allow_all"])
    cfg = CFG["fw5"] + [{"uuid": "9773c3d9-b7d6-4083-b2f5-2eada9b62970", "priority": 200000, "sequence": "111"}]
    res, _ = check("fw5", {"action": "pass", "destination_port": "18085"}, lines, cfg)
    assert res["shadow"] is None


def test_a_pass_rule_behind_an_earlier_quick_block_of_the_whole_net_is_shadowed():
    lines = list(FX["fw3"]["pf"])
    i = next(i for i, l in enumerate(lines) if "f383a738" in l)
    lines.insert(i, 'block drop in log quick on vtnet1_vlan10 inet from 198.18.102.0/24 to any '
                    'label "aaaaaaaa-0000-4000-8000-000000000001"')
    cfg = [{"uuid": "aaaaaaaa-0000-4000-8000-000000000001", "priority": 400000, "sequence": "40"}] + CFG["fw3"]
    res, _ = check("fw3", {"action": "pass", "destination_port": "18085"}, lines, cfg)
    assert res["shadow"]["label"].startswith("aaaaaaaa") and res["shadow"]["decision"] == "block"


def test_non_quick_rule_is_shadowed_by_a_later_rule_with_another_decision():
    lines = list(FX["fw3"]["pf"]) + ['block drop in log on vtnet1_vlan10 inet all label "bbbbbbbb-0000-4000-8000-000000000002"']
    cfg = CFG["fw3"] + [{"uuid": "bbbbbbbb-0000-4000-8000-000000000002", "priority": 400000, "sequence": "9000"}]
    res, _ = check("fw3", {"action": "pass", "protocol": "any", "source_net": "any", "destination_net": "any",
                           "quick": "0"}, lines, cfg)
    assert res["shadow"]["position"] == "later" and res["shadow"]["label"].startswith("bbbbbbbb")


@pytest.mark.parametrize("line", [
    'pass in quick on vtnet1_vlan10 inet from <clients> to any flags S/SA keep state label "cccccccc-0000-4000-8000-000000000003"',
    'pass in quick on vtnet1_vlan10 inet from ! 198.18.103.0/24 to any flags S/SA keep state label "cccccccc-0000-4000-8000-000000000003"',
    'pass in quick on vtnet1_vlan10 inet proto tcp from any to any port > 1024 flags S/SA keep state label "cccccccc-0000-4000-8000-000000000003"',
    'pass in quick on vtnet1_vlan10 inet from any to any tagged FOO flags S/SA keep state label "cccccccc-0000-4000-8000-000000000003"',
    'pass in quick on vtnet1_vlan10 inet from any to { 198.18.110.61 198.18.110.62 } flags S/SA keep state label "cccccccc-0000-4000-8000-000000000003"'])
def test_what_cannot_be_decided_never_refuses(line):
    lines = list(FX["fw3"]["pf"])
    lines.insert(next(i for i, l in enumerate(lines) if "f383a738" in l), line)
    cfg = [{"uuid": "cccccccc-0000-4000-8000-000000000003", "priority": 400000, "sequence": "40"}] + CFG["fw3"]
    res, _ = check("fw3", {"action": "block", "destination_port": "18087"}, lines, cfg)
    assert res["shadow"] is None and res["undecided"]


@pytest.mark.parametrize("line, shadowed", [
    ('pass in quick on vtnet1_vlan10 inet proto tcp from any to any port 18000:19000 flags S/SA keep state', True),
    ('pass in quick on vtnet1_vlan10 inet proto tcp from any to any port = 0 flags S/SA keep state', False),
    ('pass in quick on vtnet0 inet all flags S/SA keep state', False),
    ('pass in quick on ! vtnet0 inet all flags S/SA keep state', True),
    ('pass in quick on vlan inet all flags S/SA keep state', True),
    ('pass in quick on vtnet1_vlan10 inet6 all flags S/SA keep state', False),
    ('pass out quick on vtnet1_vlan10 inet all flags S/SA keep state', False),
    ('pass in quick on vtnet1_vlan10 inet proto udp all keep state', False),
    ('pass in quick on vtnet1_vlan10 inet from 198.18.0.0/16 to 198.18.0.0/16 flags S/SA keep state', True),
    ('pass in quick on vtnet1_vlan10 inet from 198.18.102.128/25 to any flags S/SA keep state', False),
    ('block return in quick on vtnet1_vlan10 inet all', False)])   # same decision (block) as R
def test_coverage_cases(line, shadowed):
    lines = list(FX["fw3"]["pf"])
    i = next(i for i, l in enumerate(lines) if "f383a738" in l)
    lines.insert(i, line + ' label "dddddddd-0000-4000-8000-000000000004"')
    cfg = [{"uuid": "dddddddd-0000-4000-8000-000000000004", "priority": 400000, "sequence": "40"}] + CFG["fw3"]
    res, _ = check("fw3", {"action": "block", "destination_port": "18087"}, lines, cfg)
    assert (res["shadow"] is not None) is shadowed, (line, res)


def test_tcp_udp_rule_is_only_shadowed_when_both_protocols_are_covered():
    for proto, shadowed in (("tcp", False), ("{ tcp udp }", True)):
        lines = list(FX["fw3"]["pf"])
        i = next(i for i, l in enumerate(lines) if "f383a738" in l)
        lines.insert(i, f'pass in quick on vtnet1_vlan10 inet proto {proto} all keep state label "eeeeeeee-0000-4000-8000-000000000005"')
        cfg = [{"uuid": "eeeeeeee-0000-4000-8000-000000000005", "priority": 400000, "sequence": "40"}] + CFG["fw3"]
        res, _ = check("fw3", {"action": "block", "protocol": "TCP/UDP", "destination_port": "53"}, lines, cfg)
        assert (res["shadow"] is not None) is shadowed, proto


def test_the_old_version_of_a_changed_rule_is_never_its_own_shadow():
    # set: the fixture pass 18088 (fw-3, seq 52) becomes block 18088 - its own current pass line must not count
    own = "07015ed4-388d-451c-bdfc-a9c4786500f4"
    res, _ = check("fw3", {"action": "block", "destination_port": "18088", "sequence": "52"}, own=own)
    assert res["shadow"] is None


def test_position_with_the_same_sequence_is_not_predicted_as_after():
    earlier, later, pos = SH.predicted_position("50", CFG["fw3"], FX["fw3"]["pf"])
    assert pos["same_sequence"] == ["f383a738-ca84-4e63-a7d1-17eaece65556"]
    idx = SH.label_index(FX["fw3"]["pf"])
    assert max(earlier) < min(idx["f383a738-ca84-4e63-a7d1-17eaece65556"])


def test_no_anchor_no_prediction():
    earlier, later, pos = SH.predicted_position("45", [], FX["fw3"]["pf"])
    assert earlier is None and "anchor" in pos["reason"]


def test_actual_position_uses_the_rules_own_lines():
    earlier, later = SH.actual_position("a0c8c9a5-0ee0-49ad-8f50-732361d824c9", FX["fw3"]["pf"])
    i = SH.label_index(FX["fw3"]["pf"])["a0c8c9a5-0ee0-49ad-8f50-732361d824c9"][0]
    assert earlier == list(range(0, i)) and later[0] == i + 1


# ------------------------------------------------------------------ 0.1.41: floating and outbound rules

def _r(**rule):
    return SH.rule_from_expected(E.expected(dict(BASE, **rule), None, DEVS))


def test_an_outbound_rule_is_shadowed_only_by_rules_for_its_direction():
    c = ctx("fw5")
    out_block = _r(action="block", interface="wan", direction="out", destination_port="18087")
    assert SH.covers(SH.parse_any("pass out quick on vtnet0 inet all flags S/SA keep state"), out_block, c) is True
    assert SH.covers(SH.parse_any("pass quick on vtnet0 inet all flags S/SA keep state"), out_block, c) is True
    assert SH.covers(SH.parse_any("pass quick inet all flags S/SA keep state"), out_block, c) is True
    assert SH.covers(SH.parse_any("pass in quick on vtnet0 inet all flags S/SA keep state"), out_block, c) is False
    assert SH.covers(SH.parse_any("pass out quick on vtnet1_vlan10 inet all flags S/SA keep state"), out_block, c) is False


def test_a_rule_for_both_directions_or_every_interface_needs_an_equally_wide_shadow():
    c = ctx("fw5")
    both = _r(action="block", interface="lan,wan", direction="any", destination_port="18087")
    assert SH.covers(SH.parse_any("pass in quick on vtnet0 inet all flags S/SA keep state"), both, c) is False
    assert SH.covers(SH.parse_any("pass quick on vtnet0 inet all flags S/SA keep state"), both, c) is False   # lan missing
    assert SH.covers(SH.parse_any("pass quick inet all flags S/SA keep state"), both, c) is True
    every = _r(action="block", interface="", direction="in", destination_port="18087")
    assert SH.covers(SH.parse_any("pass in quick on vtnet1_vlan10 inet all flags S/SA keep state"), every, c) is False
    assert SH.covers(SH.parse_any("pass in quick inet all flags S/SA keep state"), every, c) is True


def test_a_floating_rule_is_placed_among_the_floating_rules():
    lines = ['pass quick inet proto tcp from any to 198.18.110.61 port = 18087 flags S/SA keep state label "aaaaaaaa-0000-0000-0000-000000000001"',
             'pass in quick on vtnet1_vlan10 inet all flags S/SA keep state label "aaaaaaaa-0000-0000-0000-000000000002"']
    cfg = [{"uuid": "aaaaaaaa-0000-0000-0000-000000000001", "priority": 200000, "sequence": "10"},
           {"uuid": "aaaaaaaa-0000-0000-0000-000000000002", "priority": 400000, "sequence": "1"}]
    earlier, later, _ = SH.predicted_position("20", cfg, lines, priority=200000)
    assert earlier == [0] and later == [1]                    # after the floating rule, before the interface rule
    r = _r(action="block", interface="", direction="in", destination_port="18087", sequence="20")
    res = SH.find(r, lines, earlier, later, ctx("fw5"))
    assert res["shadow"] and res["shadow"]["position"] == "earlier"
