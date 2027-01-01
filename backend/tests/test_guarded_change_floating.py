"""Plugin 0.1.41: floating and outbound rules - what OPNexus accepts and which behaviour test it derives."""
from types import SimpleNamespace

import pytest

from app.services.guarded_change import engine
from app.services.guarded_change.service import validate_change

U = "a9693855-6195-4b57-8dfe-17385b29ecaf"
BASE = {"action": "block", "protocol": "TCP", "destination_net": "198.18.110.61", "destination_port": "18087",
        "enabled": "1", "ipprotocol": "inet"}


@pytest.mark.parametrize("interface, direction", [("lan", "in"), ("wan", "out"), ("", "in"), ("lan,wan", "any"),
                                                  ("opt1,opt12,wan", "out")])
def test_floating_and_outbound_rules_are_accepted(interface, direction):
    v = validate_change({"op": "add", "rule": dict(BASE, interface=interface, direction=direction)})
    assert v["rule"]["interface"] == interface and v["rule"]["direction"] == direction


@pytest.mark.parametrize("field, value", [("direction", "both"), ("interface", "lan,"), ("interface", "lan;wan"),
                                          ("interface", "LAN"), ("interface", ",wan")])
def test_bad_direction_or_interface_list_is_refused(field, value):
    from fastapi import HTTPException
    with pytest.raises(HTTPException):
        validate_change({"op": "add", "rule": {**BASE, "interface": "lan", "direction": "in", field: value}})


def _op(rule, test_ip="198.18.102.195"):
    return SimpleNamespace(profile={"test_ip": test_ip, "probes": []}, change={"op": "add", "rule": rule},
                           fw_status={"post": rule, "uuid": U})


def test_an_outbound_rule_from_any_gets_its_behaviour_test():
    p, why = engine.behaviour_probe(_op(dict(BASE, interface="wan", direction="out", source_net="any")))
    assert p and p["expect"] == "drop" and p["expect_rule"] == U, why


def test_an_outbound_rule_with_a_source_network_gets_none_because_of_nat():
    p, why = engine.behaviour_probe(_op(dict(BASE, interface="wan", direction="out", source_net="198.18.102.0/24")))
    assert p is None and "nach NAT" in why


def test_a_floating_rule_with_the_interface_network_as_source_is_inside():
    p, why = engine.behaviour_probe(_op(dict(BASE, interface="lan,wan", direction="in", source_net="lan")))
    assert p and p["expect"] == "drop", why


def test_an_older_plugin_is_refused_before_the_pretest():
    from app.services.guarded_change.fwapi import scope_problems
    old = {"plugin_version": "0.1.40", "scope": {"change_types": {"rule": {"ops": ["add", "set", "delete"]}}}}
    new = {"plugin_version": "0.1.41", "scope": dict(old["scope"], rule_directions=["in", "out", "any"], rule_floating=True)}
    out = {"op": "add", "rule": dict(BASE, interface="wan", direction="out")}
    flt = {"op": "add", "rule": dict(BASE, interface="lan,wan", direction="in")}
    assert scope_problems(old, out, {}) == ["Plugin 0.1.40 kann keine Regeln mit Richtung out (Plugin aktualisieren)"]
    assert scope_problems(old, flt, {}) == ["Plugin 0.1.40 kann keine Floating-Regeln (Plugin aktualisieren)"]
    assert scope_problems(old, {"op": "add", "rule": dict(BASE, interface="lan", direction="in")}, {}) == []
    assert scope_problems(new, out, {}) == [] and scope_problems(new, flt, {}) == []
    cs = {"type": "changeset", "parts": [out, {"type": "route", "op": "add", "route": {}}]}
    assert "Plugin 0.1.40 kann keine Regeln mit Richtung out (Plugin aktualisieren)" in scope_problems(old, cs, {})


def test_an_older_plugin_is_refused_for_ipv6_routes_and_gateways():
    from app.services.guarded_change.fwapi import scope_problems
    old = {"plugin_version": "0.1.41", "scope": {}}
    new = {"plugin_version": "0.1.42", "scope": {"ipv6_types": ["rule", "route", "gateway"]}}
    r6 = {"type": "route", "op": "add", "route": {"network": "2001:db8:5c:99::/64", "gateway": "LAB_GW6"}}
    g6 = {"type": "gateway", "op": "add", "gateway": {"name": "G6", "interface": "opt2", "gateway": "2001:db8:5c:30::2"}}
    r4 = {"type": "route", "op": "add", "route": {"network": "198.51.100.0/24", "gateway": "LAB_GW"}}
    assert scope_problems(old, r6, {}) == ["Plugin 0.1.41 kann keine IPv6-Routen (Plugin aktualisieren)"]
    assert scope_problems(old, g6, {}) == ["Plugin 0.1.41 kann keine IPv6-Gateways (Plugin aktualisieren)"]
    assert scope_problems(old, r4, {}) == [] and scope_problems(new, r6, {}) == [] and scope_problems(new, g6, {}) == []
