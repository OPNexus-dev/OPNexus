"""IPS management-path guard (1.47 B-3, S5): the conservative form. Pure part (evaluate) plus the refusal. Addresses only from the reserved test ranges."""
import ipaddress

import pytest

from app.services import ids_management_guard as g

MGMT = {ipaddress.ip_address("192.0.2.10")}


def iface(identifier, device, addresses=(), parent=None, management=False):
    return {"identifier": identifier, "device": device, "vlan_parent": parent, "addresses": list(addresses), "is_management": management}


NET = [iface("wan", "em0", ["198.51.100.2/24"]), iface("lan", "em1", ["192.0.2.1/24"]), iface("opt1", "em2", ["203.0.113.1/24"])]
GW = [{"interface": "wan", "is_default": True, "disabled": False}]


def run(mode="ips", engine="netmap", selected=("opt1",), interfaces=None, vips=(), gateways=None, management=MGMT, readable=True):
    return g.evaluate("h1", "fw1", mode=mode, engine=engine, selected=list(selected), interfaces=NET if interfaces is None else interfaces, vips=list(vips),
                      gateways=GW if gateways is None else gateways, management=management, readable=readable)


def reasons(result):
    return sorted(f["reason"] for f in result["findings"])


def test_ids_mode_never_touches_the_path():
    for selected in (("lan",), ("wan", "lan", "opt1")):
        assert run(mode="ids", selected=selected)["risk"] == "none"


def test_ips_on_a_side_interface_is_none():
    assert run(selected=("opt1",))["risk"] == "none"


def test_ips_on_the_management_interface_blocks():
    result = run(selected=("lan",))
    assert result["risk"] == "blocks" and reasons(result) == ["management_interface"]


def test_interface_given_by_device_name_is_the_same():
    assert run(selected=("em1",))["risk"] == "blocks"


def test_is_management_flag_counts_too():
    nets = [iface("lan", "em1", ["10.255.0.1/24"], management=True)]
    assert run(selected=("lan",), interfaces=nets)["risk"] == "blocks"


def test_carp_vip_as_management_address_blocks_its_interface():
    nets = [iface("lan", "em1", ["192.0.2.2/24"]), iface("opt1", "em2", ["203.0.113.1/24"])]
    result = run(selected=("lan",), interfaces=nets, vips=[{"interface": "lan", "address": "192.0.2.10"}])
    assert result["risk"] == "blocks" and reasons(result) == ["carp_vip_interface"]


def test_vlan_parent_of_the_management_vlan_blocks():
    nets = [iface("lan", "em1.10", ["192.0.2.1/24"], parent="em1"), iface("trunk", "em1", []), iface("lan2", "em1.20", ["203.0.113.1/24"], parent="em1")]
    assert reasons(run(selected=("trunk",), interfaces=nets)) == ["vlan_parent_of_management"]
    assert run(selected=("trunk",), interfaces=nets)["risk"] == "blocks"


def test_sibling_vlan_is_unknown_not_none():
    nets = [iface("lan", "em1.10", ["192.0.2.1/24"], parent="em1"), iface("lan2", "em1.20", ["203.0.113.1/24"], parent="em1")]
    result = run(selected=("lan2",), interfaces=nets)
    assert result["risk"] == "unknown" and reasons(result) == ["sibling_vlan_of_management"]


def test_default_gateway_carrier_blocks_when_the_path_leads_through_it():
    nets = [iface("wan", "em0", ["198.51.100.2/24"]), iface("lan", "em1", ["203.0.113.1/24"])]       # the management address is on no interface network
    assert reasons(run(selected=("wan",), interfaces=nets)) == ["default_gateway_carrier"]
    assert run(selected=("lan",), interfaces=nets)["risk"] == "none"


def test_no_default_gateway_and_no_on_link_network_is_unclear():
    nets = [iface("wan", "em0", ["198.51.100.2/24"]), iface("lan", "em1", ["203.0.113.1/24"])]
    result = run(selected=("lan",), interfaces=nets, gateways=[])
    assert result["risk"] == "unknown" and reasons(result) == ["path_unclear"]


def test_lagg_bridge_and_tunnel_devices_are_unknown():
    nets = NET + [iface("opt2", "lagg0", []), iface("opt3", "ovpns1", []), iface("opt4", "bridge0", [])]
    for name in ("opt2", "opt3", "opt4"):
        assert run(selected=(name,), interfaces=nets)["risk"] == "unknown"


def test_divert_is_unknown_never_none():
    result = run(engine="divert", selected=("opt1",))
    assert result["risk"] == "unknown" and reasons(result) == ["divert_effect_unknown"]


def test_unknown_management_address_is_unknown():
    result = run(management=set(), selected=("opt1",))
    assert result["risk"] == "unknown" and result["opnexus_address_known"] is False


def test_unreadable_network_is_unavailable_and_unknown():
    result = run(readable=False)
    assert result["status"] == "unavailable" and result["risk"] == "unknown"


def test_unknown_interface_is_unknown():
    assert reasons(run(selected=("opt9",))) == ["interface_unknown"]


def test_a_sure_finding_wins_over_unknown_ones():
    assert run(selected=("lan", "opt1", "opt9"))["risk"] == "blocks"


# ── admin sources ───────────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_admin_sources_covered_by_a_pass_rule():
    rules = [{"enabled": True, "action": "pass", "source": "198.51.100.0/24"}, {"enabled": False, "action": "pass", "source": "203.0.113.0/24"}, {"enabled": True, "action": "drop", "source": "192.0.2.0/24"}]
    assert g.admin_sources_exposed(["198.51.100.7", "203.0.113.5/32", "192.0.2.9", "2001:db8::1"], rules) == ["192.0.2.9", "2001:db8::1", "203.0.113.5/32"]
    assert g.admin_sources_exposed([], rules) == []
    assert g.admin_sources_exposed(["198.51.100.7"], rules) == []


# ── the refusal ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

class _Host:
    id = "h1"
    name = "fw1"
    base_url = "https://fw1.test"


async def _answer(monkeypatch, result):
    async def fake(db, host, desired, selected):
        return result
    monkeypatch.setattr(g, "check", fake)


@pytest.mark.asyncio
async def test_sure_finding_is_refused_even_when_acknowledged(monkeypatch):
    from fastapi import HTTPException
    await _answer(monkeypatch, run(selected=("lan",)))
    for ack in (False, True):
        with pytest.raises(HTTPException) as caught:
            await g.checked(None, _Host(), {}, ["lan"], acknowledge_unknown=ack)
        assert caught.value.status_code == 409


@pytest.mark.asyncio
async def test_unknown_is_refused_until_acknowledged(monkeypatch):
    from fastapi import HTTPException
    await _answer(monkeypatch, run(engine="divert"))
    with pytest.raises(HTTPException):
        await g.checked(None, _Host(), {}, ["opt1"], acknowledge_unknown=False)
    assert await g.checked(None, _Host(), {}, ["opt1"], acknowledge_unknown=True)


@pytest.mark.asyncio
async def test_none_passes(monkeypatch):
    await _answer(monkeypatch, run())
    assert await g.checked(None, _Host(), {}, ["opt1"], acknowledge_unknown=False) == []


def test_carp_interfaces_are_named():
    nets = NET + [iface("opt2", "em3", ["198.51.100.9/24"])]
    vips = [{"interface": "opt1", "address": "203.0.113.5", "mode": "carp"}, {"interface": "opt2", "address": "198.51.100.10", "mode": "ipalias"}]
    assert g.carp_interfaces(["opt1", "opt2", "wan"], nets, vips) == ["opt1"]
    assert g.carp_interfaces([], nets, vips) == []
