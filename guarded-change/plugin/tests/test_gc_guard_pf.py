"""0.1.10 (review R6R-06): rollback / resolve / verify check the VALUES in pf, not only the label."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_type_rule as G  # noqa: E402 - 0.1.13: the rule change type owns the pf checks

U = "cff96d82-13f5-41c7-98aa-ba81f7d44aca"
RULE = {"enabled": "1", "action": "pass", "quick": "1", "interface": "lan", "direction": "in", "ipprotocol": "inet",
        "protocol": "TCP", "source_net": "198.18.102.0/24", "destination_net": "198.18.110.61", "log": "1",
        "statetype": "keep", "destination_port": "18088"}


def line(port):
    return (f'pass in log quick on vtnet1_vlan10 inet proto tcp from 198.18.102.0/24 to 198.18.110.61 port = {port} '
            f'flags S/SA keep state label "{U}"')


@pytest.fixture
def pf(monkeypatch):
    state = {"lines": []}
    monkeypatch.setattr(G, "pf_label_lines", lambda label: list(state["lines"]))
    monkeypatch.setattr(G, "logical_interfaces", lambda: {"lan": "vtnet1_vlan10"})
    return state


def test_a_failed_reload_after_restoring_a_set_is_not_verified(pf):
    pf["lines"] = [line(18089)]                                  # pf still has the unconfirmed value
    ok, detail = G.pf_reflects({}, U, dict(RULE))                 # config restored to 18088
    assert not ok and detail["method"] == "expected" and detail["differences"][0]["dport"]["active"] == "= 18089"
    pf["lines"] = [line(18088)]
    assert G.pf_reflects({}, U, dict(RULE))[0]


def test_disabled_rule_must_be_absent(pf):
    pf["lines"] = [line(18088)]
    assert not G.pf_reflects({}, U, dict(RULE, enabled="0"))[0]
    pf["lines"] = []
    assert G.pf_reflects({}, U, dict(RULE, enabled="0"))[0]


def test_a_restored_rule_with_a_port_alias_is_checked_against_the_snapshot_before_apply(pf):
    pre = dict(RULE, destination_port="web_ports")               # not expressible as an expected pf line
    alias_line = line("<web_ports>").replace("port = <web_ports>", "port = <web_ports:3>")
    d = {"pre": pre, "post": dict(RULE, destination_port="18089"), "pre_pf": [alias_line], "post_pf": [line(18089)]}
    pf["lines"] = [alias_line.replace(":3>", ":4>")]             # table count differs: normalised
    ok, detail = G.pf_reflects(d, U, dict(pre))
    assert ok and detail["method"] == "snapshot_before_apply"
    pf["lines"] = [line(18089)]                                  # reload failed: still the unconfirmed line
    assert not G.pf_reflects(d, U, dict(pre))[0]


def test_unexpressible_rule_still_showing_the_unconfirmed_line_is_refused(pf):
    cur = dict(RULE, destination_port="web_ports")               # a person configured an alias by hand
    d = {"pre": dict(RULE), "post": dict(RULE, destination_port="18089"), "post_pf": [line(18089)]}
    pf["lines"] = [line(18089)]
    ok, detail = G.pf_reflects(d, U, cur)
    assert not ok and detail["method"] == "snapshot_unconfirmed"
