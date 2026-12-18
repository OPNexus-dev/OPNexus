"""1.44 Phase 2, P2-15: Kea's general settings (kind `kea_settings`) with the protection of plan 6.4.

The settings object and the flow around it are tested in test_network_settings_kind.py; here the whitelist, the value checks and every rule of the
protection: a block for a hand-written configuration (`manual_config`) and for a second DHCP server on an interface, a risk for DHCP that stops
for a network with leases or reservations, for the firewall rules, and for the address of OPNexus, a warning for the reset of automatic subnets
(live L-B1, F-5) and for leases that cannot be counted. Answers: the live `kea/dhcpv4/get` of a lab Kea (fixtures) with interfaces added.
"""
import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest

from app.schemas.dhcp import DhcpServices, DhcpServiceState, IscConfig, IscInterface
from app.services import dhcp_service, isc_source, kea_settings_guard, network_change_service as svc, network_kinds_dhcp as kinds
from tests.test_network import INTERFACES_INFO, _mock
from tests.test_network_changes import MGMT, PAIR, _answers, _audit, _execute, _pair, _preview, _setup, _syncs, opnexus_seen  # noqa: F401
from tests.test_network_settings_kind import Firewall

K5 = {"general.dhcp_socket_type", "general.compatibility", "general.decline_probation_period", "general.service_sockets_max_retries", "general.service_sockets_retry_wait_time",
      "lexpire.hold_reclaimed_time", "lexpire.reclaim_timer_wait_time", "lexpire.flush_reclaimed_timer_wait_time", "lexpire.max_reclaim_time", "lexpire.max_reclaim_leases",
      "lexpire.unwarned_reclaim_cycles"}      # 1.46 K5
KEA = {"general.enabled", "general.interfaces", "general.valid_lifetime", "general.fwrules", "ha.enabled", "ha.this_server_name", "ha.max_unacked_clients"} | K5


# ── the world: three interfaces with a network each, two Kea subnets (one collects its options), a reservation ─────────────────────────────

INFO = {**INTERFACES_INFO, "rows": [
    *INTERFACES_INFO["rows"],
    {"device": "vtnet2", "identifier": "opt1", "description": "DMZ", "status": "up", "is_physical": True, "mtu": "1500", "ipv4": [{"ipaddr": "192.168.77.1/24"}]},
    {"device": "vtnet3", "identifier": "opt2", "description": "GUEST", "status": "up", "is_physical": True, "mtu": "1500", "ipv4": [{"ipaddr": "192.168.88.1/24"}]},
]}
SUBNETS = {"rows": [
    {"uuid": "s1", "subnet": "192.168.77.0/24", "pools": "192.168.77.100-192.168.77.150", "description": "dmz", "option_data_autocollect": "1"},
    {"uuid": "s2", "subnet": "192.168.88.0/24", "pools": "192.168.88.100-192.168.88.150", "description": "guest", "option_data_autocollect": "0"},
    {"uuid": "s3", "subnet": "192.168.99.0/24", "pools": "192.168.99.100-192.168.99.150", "description": "nowhere", "option_data_autocollect": "1"},
]}
RESERVATIONS = {"rows": [{"uuid": "k1", "subnet": "s1", "%subnet": "192.168.77.0/24", "ip_address": "192.168.77.120", "hw_address": "02:00:00:aa:bb:dd",
                          "hostname": "rsv", "description": ""}]}
OLD = {"s1": {"routers": "192.168.77.254", "domain_name_servers": "192.168.77.253", "ntp_servers": "192.168.77.252"}}
SELECT = lambda *chosen: {k: {"value": k.upper(), "selected": 1 if k in chosen else 0} for k in ("lan", "wan", "opt1", "opt2")}  # noqa: E731


def _services(dnsmasq=(False, ()), isc=(False, False)) -> DhcpServices:
    """dnsmasq = (active, its interfaces) (None for active = unreadable); isc = (installed, running)."""
    state = lambda installed, enabled, interfaces=(): DhcpServiceState(installed=installed, enabled=enabled, running=enabled, interfaces=list(interfaces))  # noqa: E731
    return DhcpServices(backend="none", dnsmasq=state(True if dnsmasq[0] is not None else None, dnsmasq[0], dnsmasq[1]), kea=state(True, False),
                        isc=state(isc[0], isc[1]))


def _isc(*enabled_interfaces) -> IscConfig:
    return IscConfig(interfaces=[IscInterface(if_=i, enabled=True, range_from="192.0.2.10", range_to="192.0.2.20", default_lease=None, max_lease=None,
                                              domain="", dns_servers=[], gateway="", staticmaps=[]) for i in enabled_interfaces])


@pytest.fixture
def world(monkeypatch):
    """What the other DHCP services say; a test changes `state`. `asked` counts the reads."""
    state = {"services": _services(), "isc": (None, "unavailable"), "asked": {"detect": 0, "isc": 0}, "fresh": []}

    async def detect(host, *, fresh=False):
        state["asked"]["detect"] += 1
        state["fresh"].append(fresh)
        return state["services"]

    async def live(host, **kw):
        state["asked"]["isc"] += 1
        return state["isc"]

    monkeypatch.setattr(dhcp_service, "detect", detect)
    monkeypatch.setattr(isc_source, "live", live)
    return state


def _reply(value):
    return value if isinstance(value, httpx.Response) else httpx.Response(200, json=value)


async def _firewall(client, respx_mock, name, *, enabled="0", interfaces=(), fwrules="1", manual="0", subnets=SUBNETS, reservations=RESERVATIONS, base=MGMT,
                    ranges=None, info=INFO):
    extra = {} if ranges is None else {"/dnsmasq/settings/search_range": _reply(ranges)}
    host_id = await _setup(client, respx_mock, name, base=base, **{
        "/interfaces/overview/interfacesInfo": httpx.Response(200, json=info), "/kea/dhcpv4/searchSubnet": _reply(subnets),
        "/kea/dhcpv4/searchReservation": _reply(reservations), **extra})
    for uuid, old in OLD.items():
        respx_mock.get(f"{base}/api/kea/dhcpv4/getSubnet/{uuid}").mock(return_value=httpx.Response(200, json={"subnet4": {"subnet": "x", "option_data": old}}))
    fw = Firewall(respx_mock, base, extra={"enabled": enabled, "interfaces": SELECT(*interfaces), "fwrules": fwrules, "manual_config": manual})
    return host_id, fw


def _codes(items) -> list[str]:
    return [i["code"] for i in items]


def _param(plan, bucket, code) -> dict:
    return next(i["params"] for i in plan[bucket] if i["code"] == code)


async def _plan(client, host_id, **fields) -> dict:
    resp = await _preview(client, host_id, kind="kea_settings", action="set", fields=fields)
    assert resp.status_code == 200, resp.text
    return resp.json()


# ── registration, whitelist, values ──────────────────────────────────────────────────────────────────────────────────────────

def test_the_eighteen_settings_are_the_whitelist_and_the_kind_is_a_kea_kind():
    assert svc.FIELDS["kea_settings"] == KEA
    assert kinds.DHCP_KINDS["kea_settings"] == "kea" and "kea_settings" not in svc.OBJECT_COLUMNS
    assert svc.settings_kinds_without_a_service() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("field", ["general.manual_config", "lexpire.flush_reclaim_timer_wait_time", "lexpire.max_reclaim_time_ms", "general.socket_type",
                                   "ha.peers", "ha.mode", "general.service_sockets_retries", "general.decline_probation", "general", "lexpire"])
async def test_every_other_setting_is_refused(client, respx_mock, world, field):
    host_id, fw = await _firewall(client, respx_mock, "fw-k0")
    resp = await _preview(client, host_id, kind="kea_settings", action="set", fields={field: "1"})
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_FIELD_INVALID" and not fw.set.called


@pytest.mark.asyncio
@pytest.mark.parametrize("field,value", [("general.enabled", "2"), ("general.enabled", "yes"), ("general.fwrules", "on"), ("general.valid_lifetime", "abc"),
                                         ("general.valid_lifetime", "0"), ("general.valid_lifetime", "-5"), ("general.valid_lifetime", "4294967296"),
                                         ("general.valid_lifetime", "\u0663"), ("general.valid_lifetime", "72 00"), ("general.valid_lifetime", ""),
                                         ("general.interfaces", "lan,nope"), ("general.interfaces", "lan;opt1")])
async def test_a_wrong_value_is_a_422_with_the_field_name(client, respx_mock, world, field, value):
    host_id, fw = await _firewall(client, respx_mock, "fw-k1")
    resp = await _preview(client, host_id, kind="kea_settings", action="set", fields={field: value})
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_FIELD_INVALID" and resp.json()["detail"]["params"]["field"] == field
    assert not fw.backup.called and not fw.set.called


@pytest.mark.asyncio
@pytest.mark.parametrize("field,value", [("general.enabled", "1"), ("general.fwrules", "0"), ("general.valid_lifetime", "7200"), ("general.valid_lifetime", "4294967295"),
                                         ("general.interfaces", ""), ("general.interfaces", "lan,opt1,opt2")])
async def test_a_right_value_is_accepted(client, respx_mock, world, field, value):
    host_id, _ = await _firewall(client, respx_mock, "fw-k1b")
    resp = await _preview(client, host_id, kind="kea_settings", action="set", fields={field: value})
    assert resp.status_code == 200, resp.text


@pytest.mark.asyncio
async def test_an_odd_value_that_the_change_does_not_touch_is_not_refused(client, respx_mock, world):
    """The firewall holds an empty switch for the rules (a fresh model): a change of the lease time alone must not be stopped for it."""
    host_id, _ = await _firewall(client, respx_mock, "fw-k1c", fwrules="")
    assert (await _plan(client, host_id, **{"general.valid_lifetime": "7200"}))["can_execute"] is True
    resp = await _preview(client, host_id, kind="kea_settings", action="set", fields={"general.fwrules": ""})
    assert resp.status_code == 422, "but when the change sends it, it is checked"


@pytest.mark.asyncio
async def test_without_a_readable_list_of_interfaces_there_is_no_verdict_on_the_names(client, respx_mock, world):
    host_id = await _setup(client, respx_mock, "fw-k1d", **{"/interfaces/overview/interfacesInfo": httpx.Response(200, json={"rows": []}),
                                                            "/kea/dhcpv4/searchSubnet": httpx.Response(200, json={"rows": []}), "/kea/dhcpv4/searchReservation": httpx.Response(200, json={"rows": []})})
    Firewall(respx_mock, extra={"manual_config": "0"})
    resp = await _preview(client, host_id, kind="kea_settings", action="set", fields={"general.interfaces": "anything"})
    assert resp.status_code == 200, resp.text


# ── manual_config ────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_manual_config_blocks_everything(client, respx_mock, world):
    host_id, fw = await _firewall(client, respx_mock, "fw-k2", manual="1")
    for fields in ({"general.valid_lifetime": "7200"}, {"general.fwrules": "0"}, {"general.enabled": "1"}, {"general.interfaces": "opt1"}):
        plan = await _plan(client, host_id, **fields)
        assert _codes(plan["blocks"]) == ["kea_manual_config"] and plan["can_execute"] is False, fields
    refused = await _execute(client, host_id, plan["token"], kind="kea_settings", action="set", fields={"general.interfaces": "opt1"})
    assert refused.status_code == 409 and "kea_manual_config" in refused.json()["detail"]["params"]["reasons"]
    assert not fw.backup.called and not fw.set.called and await _audit(host_id) == []


@pytest.mark.asyncio
async def test_a_kea_that_is_configured_by_the_gui_is_not_blocked(client, respx_mock, world):
    host_id, _ = await _firewall(client, respx_mock, "fw-k2b", manual="0")
    plan = await _plan(client, host_id, **{"general.valid_lifetime": "7200"})
    assert "kea_manual_config" not in _codes(plan["blocks"])


# ── a second DHCP server on an interface ──────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_enabling_kea_on_an_interface_with_an_active_dnsmasq_range_is_blocked(client, respx_mock, world):
    world["services"] = _services(dnsmasq=(True, ["opt1"]))
    host_id, _ = await _firewall(client, respx_mock, "fw-k3")
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1", "general.enabled": "1"})
    assert plan["blocks"] == [{"code": "dhcp_service_conflict", "params": {"service": "dnsmasq", "interfaces": "opt1"}}] and plan["can_execute"] is False
    assert "dhcp_service_conflict" not in _codes(plan["risks"]), "it is a block, not a risk to confirm"


@pytest.mark.asyncio
async def test_kea_that_is_off_serves_nothing_even_when_its_list_still_names_interfaces(client, respx_mock, world):
    world["services"] = _services(dnsmasq=(True, ["opt1"]))
    host_id, _ = await _firewall(client, respx_mock, "fw-k3off", enabled="0", interfaces=("opt1",))
    plan = await _plan(client, host_id, **{"general.enabled": "1"})
    assert _codes(plan["blocks"]) == ["dhcp_service_conflict"], "switching Kea on makes it serve opt1, the old list does not count as served"


@pytest.mark.asyncio
async def test_enabling_kea_on_an_interface_with_active_isc_is_blocked(client, respx_mock, world):
    world["services"] = _services(isc=(True, True))
    world["isc"] = (_isc("opt1", "lan"), "ok")
    host_id, fw = await _firewall(client, respx_mock, "fw-k3b")
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1,opt2", "general.enabled": "1"})
    assert plan["blocks"] == [{"code": "dhcp_service_conflict", "params": {"service": "ISC", "interfaces": "opt1"}}]
    refused = await _execute(client, host_id, plan["token"], kind="kea_settings", action="set", fields={"general.interfaces": "opt1,opt2", "general.enabled": "1"})
    assert refused.status_code == 409 and not fw.set.called and not fw.backup.called


@pytest.mark.asyncio
async def test_another_interface_than_the_ones_of_the_other_services_is_free_of_the_interface_conflict(client, respx_mock, world):
    """The interface conflict is about the interface; with dnsmasq or ISC on (any interface) Kea is blocked for a different reason (UDP port 67), see below.
    ISC that is not running is no conflict at all."""
    world["services"] = _services(dnsmasq=(False, ()), isc=(True, False))
    world["isc"] = (_isc("wan"), "ok")
    host_id, _ = await _firewall(client, respx_mock, "fw-k3c")
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1,opt2", "general.enabled": "1"})
    assert plan["blocks"] == [] and "dhcp_service_conflict_unknown" not in _codes(plan["risks"])


@pytest.mark.asyncio
async def test_the_state_of_the_services_is_read_fresh_when_kea_is_switched_on_and_not_for_a_setting_that_does_not_ask(client, respx_mock, world):
    """Live 1.44 LE-2: ISC was switched off, the next step "Kea on" stayed blocked for five minutes (the cached detection)."""
    host_id, fw = await _firewall(client, respx_mock, "fw-k3fresh")
    await _plan(client, host_id, **{"general.enabled": "1"})
    assert world["fresh"] == [True], "the switch is decided by what runs now"
    world["fresh"].clear()
    running, _ = await _firewall(client, respx_mock, "fw-k3fresh2", enabled="1", interfaces=("opt1",), base="https://10.20.31.74")
    await _plan(client, running, **{"general.interfaces": "opt1,opt2"})
    assert world["fresh"] and not any(world["fresh"]), "an interface that comes in to a running Kea may use the cached state"


@pytest.mark.asyncio
async def test_switching_kea_on_while_isc_runs_on_any_interface_is_blocked(client, respx_mock, world):
    """Live 1.44 (LD-1): ISC dhcpd holds UDP *:67 on every address, so Kea got no socket on opt1/opt2 while ISC served `wan`, and the change was verified."""
    world["services"] = _services(isc=(True, True))
    world["isc"] = (_isc("wan"), "ok")
    host_id, fw = await _firewall(client, respx_mock, "fw-k3isc")
    fields = {"general.interfaces": "opt1,opt2", "general.enabled": "1"}
    plan = await _plan(client, host_id, **fields)
    assert plan["blocks"] == [{"code": "kea_blocked_by_isc", "params": {}}] and plan["can_execute"] is False
    refused = await _execute(client, host_id, plan["token"], kind="kea_settings", action="set", fields=fields)
    assert refused.status_code == 409 and "kea_blocked_by_isc" in refused.json()["detail"]["params"]["reasons"] and not fw.set.called and not fw.backup.called
    nothing = await _plan(client, host_id, **{"general.enabled": "1"})
    assert _codes(nothing["blocks"]) == ["kea_blocked_by_isc"], "also with an empty list of interfaces: the switch is what counts"
    both = _services(dnsmasq=(True, ["lan"]), isc=(True, True))
    world["services"] = both
    two = await _plan(client, host_id, **fields)
    assert _codes(two["blocks"]) == ["kea_blocked_by_dnsmasq", "kea_blocked_by_isc"], "two services, two reasons"


@pytest.mark.asyncio
async def test_switching_kea_on_while_isc_is_stopped_but_set_up_is_a_risk_not_silence(client, respx_mock, world):
    """G4 fix (A M-3): dhcpd stopped by hand (or crashed) but enabled for `wan`: at the next start it binds *:67 and Kea is deaf. The same-interface path
    already said so; the any-interface path saw only "not running"."""
    world["services"] = _services(isc=(True, False))
    world["isc"] = (_isc("wan"), "ok")
    host_id, _ = await _firewall(client, respx_mock, "fw-k3idle")
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1,opt2", "general.enabled": "1"})
    assert plan["blocks"] == [] and plan["requires_acknowledgement"] is True
    assert _param(plan, "risks", "dhcp_isc_configured_inactive") == {"service": "Kea", "interfaces": "wan"}
    world["isc"] = (_isc(), "ok")                                   # set up nowhere: nothing to say
    assert "dhcp_isc_configured_inactive" not in _codes((await _plan(client, host_id, **{"general.enabled": "1"}))["risks"])
    world["isc"] = (None, "unavailable")                            # cannot be read: it may be enabled there
    unknown = await _plan(client, host_id, **{"general.enabled": "1"})
    assert _param(unknown, "risks", "dhcp_service_conflict_unknown") == {"services": "ISC"}
    world["isc"] = (_isc("wan"), "ok")
    world["services"] = _services(isc=(False, False))               # plugin not installed: not asked
    world["asked"]["isc"] = 0
    assert "dhcp_isc_configured_inactive" not in _codes((await _plan(client, host_id, **{"general.enabled": "1"}))["risks"]) and world["asked"]["isc"] == 0


@pytest.mark.asyncio
async def test_a_stopped_isc_on_the_interface_of_kea_is_one_risk_and_a_running_kea_is_not_asked_for_it(client, respx_mock, world):
    world["services"] = _services(isc=(True, False))
    world["isc"] = (_isc("opt1"), "ok")
    host_id, _ = await _firewall(client, respx_mock, "fw-k3idle2")
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1,opt2", "general.enabled": "1"})
    assert _codes(plan["risks"]).count("dhcp_service_conflict_inactive") == 1 and "dhcp_isc_configured_inactive" not in _codes(plan["risks"])
    running, _ = await _firewall(client, respx_mock, "fw-k3idle3", enabled="1", interfaces=("opt1",), base="https://10.20.31.73")
    world["isc"] = (_isc("wan"), "ok")
    assert "dhcp_isc_configured_inactive" not in _codes((await _plan(client, running, **{"general.valid_lifetime": "7200"}))["risks"]), "Kea is on already: not the switch"


@pytest.mark.asyncio
async def test_isc_on_the_interface_of_kea_is_one_block_not_two(client, respx_mock, world):
    world["services"] = _services(isc=(True, True))
    world["isc"] = (_isc("opt1"), "ok")
    host_id, _ = await _firewall(client, respx_mock, "fw-k3isc2")
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1,opt2", "general.enabled": "1"})
    assert plan["blocks"] == [{"code": "dhcp_service_conflict", "params": {"service": "ISC", "interfaces": "opt1"}}]


@pytest.mark.asyncio
async def test_an_isc_that_cannot_be_told_is_a_risk_when_kea_is_switched_on_and_a_running_kea_does_not_ask(client, respx_mock, world):
    services = _services(isc=(None, None))
    world["services"] = services
    host_id, _ = await _firewall(client, respx_mock, "fw-k3isc3")
    unknown = await _plan(client, host_id, **{"general.enabled": "1"})
    assert unknown["blocks"] == [] and _param(unknown, "risks", "dhcp_service_conflict_unknown") == {"services": "ISC"} and unknown["requires_acknowledgement"] is True
    world["services"] = _services(isc=(True, True))
    running, _ = await _firewall(client, respx_mock, "fw-k3isc4", enabled="1", interfaces=("opt1",), base="https://10.20.31.72")
    world["asked"]["detect"] = 0
    assert (await _plan(client, running, **{"general.valid_lifetime": "7200"}))["blocks"] == [], "Kea is on already: a change of the lease time is not the switch"
    assert world["asked"]["detect"] == 0


@pytest.mark.asyncio
async def test_switching_kea_on_while_dnsmasq_hands_out_addresses_is_blocked_on_any_interface(client, respx_mock, world):
    """Live 1.44 (LBC-1): dnsmasq binds *:67 and Kea <interface address>:67, so Kea ran without a socket (`DHCP4_OPEN_SOCKETS_FAILED`) and the change
    was reported as verified. The firewall's strictbind setting is not read: blocked regardless of it, even on another interface."""
    world["services"] = _services(dnsmasq=(True, ["lan"]))
    host_id, fw = await _firewall(client, respx_mock, "fw-k3x")
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1,opt2", "general.enabled": "1"})
    assert plan["blocks"] == [{"code": "kea_blocked_by_dnsmasq", "params": {}}] and plan["can_execute"] is False
    refused = await _execute(client, host_id, plan["token"], kind="kea_settings", action="set", fields={"general.interfaces": "opt1,opt2", "general.enabled": "1"})
    assert refused.status_code == 409 and "kea_blocked_by_dnsmasq" in refused.json()["detail"]["params"]["reasons"] and not fw.set.called and not fw.backup.called
    nothing = await _plan(client, host_id, **{"general.enabled": "1"})
    assert _codes(nothing["blocks"]) == ["kea_blocked_by_dnsmasq"], "also with an empty list of interfaces: the switch is what counts"


@pytest.mark.asyncio
async def test_the_interface_conflict_and_the_port_conflict_are_one_block_not_two(client, respx_mock, world):
    world["services"] = _services(dnsmasq=(True, ["opt1"]))
    host_id, _ = await _firewall(client, respx_mock, "fw-k3y")
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1", "general.enabled": "1"})
    assert _codes(plan["blocks"]) == ["dhcp_service_conflict"]


@pytest.mark.asyncio
async def test_a_dnsmasq_without_ranges_or_switched_off_does_not_stop_kea_and_one_that_cannot_be_read_is_a_risk(client, respx_mock, world):
    world["services"] = _services(dnsmasq=(False, ()))
    host_id, _ = await _firewall(client, respx_mock, "fw-k3z")
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1", "general.enabled": "1"})
    assert plan["blocks"] == [] and plan["risks"] == []
    world["services"] = _services(dnsmasq=(None, ()))
    unknown = await _plan(client, host_id, **{"general.enabled": "1"})
    assert unknown["blocks"] == [] and _param(unknown, "risks", "dhcp_service_conflict_unknown") == {"services": "dnsmasq"}
    both = await _plan(client, host_id, **{"general.interfaces": "opt1", "general.enabled": "1"})
    assert _param(both, "risks", "dhcp_service_conflict_unknown") == {"services": "dnsmasq"}, "named once, although two reads of the same service were unclear"


@pytest.mark.asyncio
async def test_a_dnsmasq_that_cannot_be_read_is_a_risk_when_an_interface_comes_in_to_a_running_kea(client, respx_mock, world):
    """Kea is on already (nothing is switched on): the interface that comes in is the only reason to ask dnsmasq, and an unreadable answer is a risk, no block, no nothing."""
    world["services"] = _services(dnsmasq=(None, ()))
    host_id, _ = await _firewall(client, respx_mock, "fw-k3u", enabled="1", interfaces=("opt1",))
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1,opt2"})
    assert plan["blocks"] == [] and _param(plan, "risks", "dhcp_service_conflict_unknown") == {"services": "dnsmasq"}
    world["services"] = _services(dnsmasq=(False, ()))
    assert "dhcp_service_conflict_unknown" not in _codes((await _plan(client, host_id, **{"general.interfaces": "opt1,opt2"}))["risks"])


@pytest.mark.asyncio
async def test_switching_kea_off_or_changing_a_running_kea_does_not_ask_dnsmasq(client, respx_mock, world):
    world["services"] = _services(dnsmasq=(True, ["lan"]))
    host_id, _ = await _firewall(client, respx_mock, "fw-k3w", enabled="1", interfaces=("opt1",))
    assert (await _plan(client, host_id, **{"general.enabled": "0"}))["blocks"] == []
    assert (await _plan(client, host_id, **{"general.valid_lifetime": "7200"}))["blocks"] == []
    assert world["asked"]["detect"] == 0


@pytest.mark.asyncio
async def test_only_the_interfaces_that_come_in_are_looked_at(client, respx_mock, world):
    """Kea already serves opt1 (the other service on it is somebody else's mistake, not this change's): an unrelated change must not be blocked for it."""
    world["services"] = _services(dnsmasq=(True, ["opt1"]))
    host_id, _ = await _firewall(client, respx_mock, "fw-k3d", enabled="1", interfaces=("opt1",))
    assert (await _plan(client, host_id, **{"general.valid_lifetime": "7200"}))["blocks"] == []
    assert world["asked"] == {"detect": 0, "isc": 0}, "nothing comes in: the other services are not even asked"
    blocked = await _plan(client, host_id, **{"general.interfaces": "opt1,opt2"})
    assert blocked["blocks"] == [], "opt2 is new and free"
    again = await _plan(client, host_id, **{"general.enabled": "0"})
    assert again["blocks"] == []


@pytest.mark.asyncio
async def test_switching_kea_on_counts_all_its_interfaces_as_new(client, respx_mock, world):
    world["services"] = _services(dnsmasq=(True, ["opt1"]))
    host_id, _ = await _firewall(client, respx_mock, "fw-k3e", enabled="0", interfaces=("opt1",))
    plan = await _plan(client, host_id, **{"general.enabled": "1"})
    assert _codes(plan["blocks"]) == ["dhcp_service_conflict"]


@pytest.mark.asyncio
async def test_an_isc_that_is_not_installed_serves_nothing_and_is_not_asked(client, respx_mock, world):
    host_id, _ = await _firewall(client, respx_mock, "fw-k3f")
    world["services"] = _services(isc=(False, False))
    world["isc"] = (_isc("opt1"), "ok")
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1", "general.enabled": "1"})
    assert plan["blocks"] == [] and not {"dhcp_service_conflict_unknown", "dhcp_service_conflict_inactive"} & set(_codes(plan["risks"]))
    assert world["asked"]["isc"] == 0, "the configuration is not downloaded for a service that is not there"


@pytest.mark.asyncio
async def test_an_isc_that_is_installed_but_stopped_is_a_risk_to_confirm_where_its_configuration_names_the_interface(client, respx_mock, world):
    """M1: a stopped ISC answers nobody today, but it is set up for the interface: starting it later makes two servers. Not a block, but not silent."""
    host_id, _ = await _firewall(client, respx_mock, "fw-k3f2")
    world["services"] = _services(isc=(True, False))
    world["isc"] = (_isc("opt1"), "ok")
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1,opt2", "general.enabled": "1"})
    assert plan["blocks"] == [] and _param(plan, "risks", "dhcp_service_conflict_inactive") == {"service": "ISC", "interfaces": "opt1"}
    assert plan["requires_acknowledgement"] is True and world["asked"]["isc"] == 1
    other = await _plan(client, host_id, **{"general.interfaces": "opt2", "general.enabled": "1"})
    assert "dhcp_service_conflict_inactive" not in _codes(other["risks"]), "the configuration names opt1, not opt2"
    world["isc"] = (None, "unavailable")
    unreadable = await _plan(client, host_id, **{"general.interfaces": "opt1", "general.enabled": "1"})
    assert _param(unreadable, "risks", "dhcp_service_conflict_unknown") == {"services": "ISC"}


# ── a dnsmasq range on "Any" interface (H3) ─────────────────────────────────────────────────────────────────────────────────

def _any_range(start, interface=""):
    return {"rows": [{"uuid": "r1", "interface": interface, "start_addr": start, "end_addr": start, "subnet_mask": "", "lease_time": "", "domain": "", "nosync": "0", "description": ""}]}


@pytest.mark.asyncio
async def test_a_dnsmasq_range_on_any_interface_clashes_with_the_interface_whose_network_holds_it(client, respx_mock, world):
    world["services"] = _services(dnsmasq=(True, []))          # active, but no interface ticked: the choice of the range is "Any"
    host_id, _ = await _firewall(client, respx_mock, "fw-k3i", ranges=_any_range("192.168.77.100"))
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1", "general.enabled": "1"})
    assert plan["blocks"] == [{"code": "dhcp_service_conflict", "params": {"service": "dnsmasq", "interfaces": "opt1"}}] and plan["can_execute"] is False
    free = await _plan(client, host_id, **{"general.interfaces": "opt2", "general.enabled": "1"})
    assert _codes(free["blocks"]) == ["kea_blocked_by_dnsmasq"], "the range lies in the network of opt1, not of opt2: no interface conflict, only the port conflict (dnsmasq is on)"


@pytest.mark.asyncio
async def test_a_range_on_any_interface_that_cannot_be_placed_is_unknown_never_silent(client, respx_mock, world):
    world["services"] = _services(dnsmasq=(True, []))
    host_id, _ = await _firewall(client, respx_mock, "fw-k3j", ranges=_any_range("not-an-address"))
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1", "general.enabled": "1"})
    assert _codes(plan["blocks"]) == ["kea_blocked_by_dnsmasq"] and _param(plan, "risks", "dhcp_service_conflict_unknown") == {"services": "dnsmasq"} and plan["requires_acknowledgement"] is True
    host_id, _ = await _firewall(client, respx_mock, "fw-k3k", base="https://10.20.31.40", ranges=httpx.Response(500, text="boom"))
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1", "general.enabled": "1"})
    assert _param(plan, "risks", "dhcp_service_conflict_unknown") == {"services": "dnsmasq"}, "the ranges could not be read"


@pytest.mark.asyncio
async def test_an_ipv6_range_on_any_interface_has_nothing_to_do_with_kea_v4(client, respx_mock, world):
    world["services"] = _services(dnsmasq=(True, []))
    host_id, _ = await _firewall(client, respx_mock, "fw-k3m", ranges=_any_range("2001:db8::100"))
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1", "general.enabled": "1"})
    assert _codes(plan["blocks"]) == ["kea_blocked_by_dnsmasq"] and "dhcp_service_conflict_unknown" not in _codes(plan["risks"]), "DHCPv6 is no interface clash and no doubt (only the port conflict)"
    info = {**INFO, "rows": [*INFO["rows"], {"device": "vtnet9", "identifier": "opt3", "description": "NEW", "status": "up", "is_physical": True, "mtu": "1500", "ipv4": []}]}
    host_id, _ = await _firewall(client, respx_mock, "fw-k3q", base="https://10.20.31.62", ranges=_any_range("2001:db8::100"), info=info)
    plan = await _plan(client, host_id, **{"general.interfaces": "opt3", "general.enabled": "1"})
    assert "dhcp_service_conflict_unknown" not in _codes(plan["risks"]), "an IPv6 range is not a range to place a new interface against"
    mixed = {"rows": [*_any_range("2001:db8::100")["rows"], {**_any_range("192.168.77.100")["rows"][0], "uuid": "r2"}]}
    host_id, _ = await _firewall(client, respx_mock, "fw-k3n", base="https://10.20.31.60", ranges=mixed)
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1", "general.enabled": "1"})
    assert _codes(plan["blocks"]) == ["dhcp_service_conflict"], "the IPv4 range of the same firewall still counts"


@pytest.mark.asyncio
async def test_an_any_range_and_a_new_interface_without_a_known_address_is_unknown_never_silent(client, respx_mock, world):
    world["services"] = _services(dnsmasq=(True, []))
    info = {**INFO, "rows": [*INFO["rows"], {"device": "vtnet9", "identifier": "opt3", "description": "NEW", "status": "up", "is_physical": True, "mtu": "1500", "ipv4": []}]}
    host_id, _ = await _firewall(client, respx_mock, "fw-k3o", ranges=_any_range("192.168.77.100"), info=info)
    plan = await _plan(client, host_id, **{"general.interfaces": "opt3", "general.enabled": "1"})
    assert _codes(plan["blocks"]) == ["kea_blocked_by_dnsmasq"] and _param(plan, "risks", "dhcp_service_conflict_unknown") == {"services": "dnsmasq"}
    host_id, _ = await _firewall(client, respx_mock, "fw-k3r", base="https://10.20.31.63", ranges=_any_range("192.168.88.100"), info=info)
    plan = await _plan(client, host_id, **{"general.interfaces": "opt2,opt3", "general.enabled": "1"})
    assert _param(plan, "risks", "dhcp_service_conflict_unknown") == {"services": "dnsmasq"}, "one of two new interfaces cannot be placed"
    assert _param(plan, "blocks", "dhcp_service_conflict") == {"service": "dnsmasq", "interfaces": "opt2"}, "the one that can be placed still clashes"
    host_id, _ = await _firewall(client, respx_mock, "fw-k3p", base="https://10.20.31.61", ranges=_any_range("192.168.77.100", interface="lan"), info=info)
    plan = await _plan(client, host_id, **{"general.interfaces": "opt3", "general.enabled": "1"})
    assert "dhcp_service_conflict_unknown" not in _codes(plan["risks"]), "no Any range: nothing to place"


@pytest.mark.asyncio
async def test_a_range_that_names_its_interface_is_not_an_any_range(client, respx_mock, world):
    world["services"] = _services(dnsmasq=(True, ["lan"]))
    host_id, _ = await _firewall(client, respx_mock, "fw-k3l", ranges=_any_range("192.168.77.100", interface="lan"))
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1", "general.enabled": "1"})
    assert _codes(plan["blocks"]) == ["kea_blocked_by_dnsmasq"] and "dhcp_service_conflict_unknown" not in _codes(plan["risks"]), "another interface: only the port conflict"


@pytest.mark.asyncio
async def test_a_service_that_cannot_be_read_is_a_risk_to_confirm_not_a_block_and_not_nothing(client, respx_mock, world):
    host_id, _ = await _firewall(client, respx_mock, "fw-k3g")
    world["services"] = _services(dnsmasq=(None, ()), isc=(True, None))      # dnsmasq unreadable; ISC installed, whether it runs is not known; its configuration cannot be read
    world["isc"] = (None, "throttled")
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1", "general.enabled": "1"})
    assert plan["blocks"] == [] and _param(plan, "risks", "dhcp_service_conflict_unknown") == {"services": "dnsmasq, ISC"}
    assert plan["requires_acknowledgement"] is True


@pytest.mark.asyncio
async def test_a_running_isc_with_unknown_interface_state_is_unknown_not_a_conflict(client, respx_mock, world):
    host_id, _ = await _firewall(client, respx_mock, "fw-k3h")
    services = _services(isc=(True, True))
    services.isc.enabled = None            # installed, whether it runs is not known
    world["services"], world["isc"] = services, (_isc("opt1"), "ok")
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1", "general.enabled": "1"})
    assert plan["blocks"] == [] and _param(plan, "risks", "dhcp_service_conflict_unknown") == {"services": "ISC"}


# ── DHCP stops for a network: kea_disable, kea_interface_removed ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_switching_kea_off_with_a_reservation_is_a_risk_that_names_the_subnet(client, respx_mock, world):
    host_id, _ = await _firewall(client, respx_mock, "fw-k4", enabled="1", interfaces=("opt1", "opt2"))
    plan = await _plan(client, host_id, **{"general.enabled": "0"})
    assert _param(plan, "risks", "kea_disable") == {"count": 1, "subnets": "192.168.77.0/24"}, "s2 has neither a reservation nor a lease"
    assert plan["requires_acknowledgement"] is True and "kea_leases_unknown" not in _codes(plan["warnings"])


@pytest.mark.asyncio
async def test_switching_kea_off_with_nothing_to_lose_is_no_risk(client, respx_mock, world):
    host_id, _ = await _firewall(client, respx_mock, "fw-k4b", enabled="1", interfaces=("opt2",), reservations={"rows": []})
    plan = await _plan(client, host_id, **{"general.enabled": "0"})
    assert "kea_disable" not in _codes(plan["risks"]) and plan["requires_acknowledgement"] is False


@pytest.mark.asyncio
async def test_a_lease_makes_it_a_risk_and_a_lease_elsewhere_does_not(client, respx_mock, world, opnexus_seen):
    host_id, _ = await _firewall(client, respx_mock, "fw-k4c", enabled="1", interfaces=("opt2",), reservations={"rows": []})
    opnexus_seen["leases"]["kea"] = ["192.168.88.101"]
    plan = await _plan(client, host_id, **{"general.enabled": "0"})
    assert _param(plan, "risks", "kea_disable") == {"count": 1, "subnets": "192.168.88.0/24"} and "kea_leases_unknown" not in _codes(plan["warnings"])
    opnexus_seen["leases"]["kea"] = ["10.0.0.5"]       # a lease that belongs to no subnet is no reason
    plan = await _plan(client, host_id, **{"general.enabled": "0"})
    assert "kea_disable" not in _codes(plan["risks"])


@pytest.mark.asyncio
async def test_leases_that_cannot_be_counted_count_as_leases_and_say_so(client, respx_mock, world, opnexus_seen):
    host_id, _ = await _firewall(client, respx_mock, "fw-k4d", enabled="1", interfaces=("opt2",), reservations={"rows": []})
    opnexus_seen["leases"]["kea"] = None
    plan = await _plan(client, host_id, **{"general.enabled": "0"})
    assert _param(plan, "risks", "kea_disable")["subnets"] == "192.168.77.0/24, 192.168.88.0/24, 192.168.99.0/24" and _codes(plan["warnings"]).count("kea_leases_unknown") == 1
    opnexus_seen["leases"]["kea"], opnexus_seen["leases_complete"] = [], False        # a cut table with no lease of this subnet in it: unknown too
    plan = await _plan(client, host_id, **{"general.enabled": "0"})
    assert "kea_disable" in _codes(plan["risks"]) and "kea_leases_unknown" in _codes(plan["warnings"])
    opnexus_seen["leases_complete"] = True          # a complete empty table says there are none
    plan = await _plan(client, host_id, **{"general.enabled": "0"})
    assert "kea_disable" not in _codes(plan["risks"]) and "kea_leases_unknown" not in _codes(plan["warnings"])


@pytest.mark.asyncio
async def test_the_leases_are_only_counted_when_a_subnet_loses_its_service(client, respx_mock, world, opnexus_seen, monkeypatch):
    asked = []

    async def counted(host, backend, **kw):
        asked.append(backend)
        return [], True
    monkeypatch.setattr(kinds, "_lease_read", counted)
    host_id, _ = await _firewall(client, respx_mock, "fw-k4e", enabled="1", interfaces=("opt1",))
    await _plan(client, host_id, **{"general.valid_lifetime": "7200"})
    await _plan(client, host_id, **{"general.interfaces": "opt1,opt2"})
    await _plan(client, host_id, **{"general.fwrules": "0"})
    assert asked == [], "a lifetime, an interface that comes in and the rules change nothing about who is served"
    await _plan(client, host_id, **{"general.enabled": "0"})
    assert asked == ["kea"]


@pytest.mark.asyncio
async def test_removing_an_interface_that_carries_a_subnet_with_a_reservation_is_a_risk(client, respx_mock, world):
    host_id, _ = await _firewall(client, respx_mock, "fw-k5", enabled="1", interfaces=("opt1", "opt2"))
    plan = await _plan(client, host_id, **{"general.interfaces": "opt2"})
    assert _param(plan, "risks", "kea_interface_removed") == {"count": 1, "subnets": "192.168.77.0/24"} and "kea_disable" not in _codes(plan["risks"])
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1"})
    assert "kea_interface_removed" not in _codes(plan["risks"]), "opt2 carries a subnet with nothing to lose"


@pytest.mark.asyncio
async def test_no_interface_risk_while_kea_is_off_or_when_the_interface_stays(client, respx_mock, world):
    host_id, _ = await _firewall(client, respx_mock, "fw-k5b", enabled="0", interfaces=("opt1", "opt2"))
    plan = await _plan(client, host_id, **{"general.interfaces": "opt2"})
    assert "kea_interface_removed" not in _codes(plan["risks"]) and "kea_disable" not in _codes(plan["risks"]), "off already: nothing is served"
    host_id, _ = await _firewall(client, respx_mock, "fw-k5c", base="https://10.20.30.58", enabled="1", interfaces=("opt1",))
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1,opt2"})
    assert "kea_interface_removed" not in _codes(plan["risks"])


@pytest.mark.asyncio
async def test_an_interface_that_is_removed_but_its_network_is_served_by_another_one_loses_nothing(client, respx_mock, world):
    """A subnet is served while ANY interface with an address inside it is in the list (here: the second address of the DMZ on opt2)."""
    info = {**INFO, "rows": [*INFO["rows"][:-1], {**INFO["rows"][-1], "ipv4": [{"ipaddr": "192.168.88.1/24"}, {"ipaddr": "192.168.77.2/24"}]}]}
    host_id = await _setup(client, respx_mock, "fw-k5d", **{"/interfaces/overview/interfacesInfo": httpx.Response(200, json=info),
                                                            "/kea/dhcpv4/searchSubnet": httpx.Response(200, json=SUBNETS), "/kea/dhcpv4/searchReservation": httpx.Response(200, json=RESERVATIONS)})
    for uuid, old in OLD.items():
        respx_mock.get(f"{MGMT}/api/kea/dhcpv4/getSubnet/{uuid}").mock(return_value=httpx.Response(200, json={"subnet4": {"option_data": old}}))
    Firewall(respx_mock, extra={"enabled": "1", "interfaces": SELECT("opt1", "opt2")})
    plan = await _plan(client, host_id, **{"general.interfaces": "opt2"})
    assert "kea_interface_removed" not in _codes(plan["risks"])
    # the first address of the network on an interface is the one the firewall writes into routers, DNS and NTP
    assert _param(plan, "warnings", "kea_autocollect_reset")["subnets"].startswith("192.168.77.0/24: routers 192.168.77.254 -> 192.168.77.1;")


# ── subnets that no interface address shows (H1): relayed ones, or bound to an interface by their own field ──────────────────

RELAYED = {"uuid": "s4", "subnet": "10.99.0.0/24", "pools": "10.99.0.100-10.99.0.150", "description": "behind a relay", "option_data_autocollect": "0"}
RELAYED_RSV = {"uuid": "k2", "subnet": "s4", "%subnet": "10.99.0.0/24", "ip_address": "10.99.0.50", "hw_address": "02:00:00:aa:bb:ee", "hostname": "far", "description": ""}


def _relayed(**subnet):
    """A subnet no interface of the firewall has an address in, with a reservation; the DMZ and guest subnets have none."""
    return dict(subnets={"rows": [SUBNETS["rows"][1], {**RELAYED, **subnet}]}, reservations={"rows": [RELAYED_RSV]})


@pytest.mark.asyncio
async def test_kea_off_is_a_risk_for_a_relayed_subnet_with_a_reservation(client, respx_mock, world):
    host_id, _ = await _firewall(client, respx_mock, "fw-k13", enabled="1", interfaces=("opt2",), **_relayed())
    plan = await _plan(client, host_id, **{"general.enabled": "0"})
    assert _param(plan, "risks", "kea_disable") == {"count": 1, "subnets": "10.99.0.0/24"} and plan["requires_acknowledgement"] is True


@pytest.mark.asyncio
async def test_kea_off_is_no_risk_when_no_subnet_has_a_reservation_or_a_lease(client, respx_mock, world):
    host_id, _ = await _firewall(client, respx_mock, "fw-k13b", enabled="1", interfaces=("opt2",), subnets=_relayed()["subnets"], reservations={"rows": []})
    assert "kea_disable" not in _codes((await _plan(client, host_id, **{"general.enabled": "0"}))["risks"])


@pytest.mark.asyncio
async def test_a_lease_in_a_relayed_subnet_is_counted_when_kea_goes_off(client, respx_mock, world, opnexus_seen):
    host_id, _ = await _firewall(client, respx_mock, "fw-k13c", enabled="1", interfaces=("opt2",), subnets=_relayed()["subnets"], reservations={"rows": []})
    opnexus_seen["leases"]["kea"] = ["10.99.0.77"]
    assert _param(await _plan(client, host_id, **{"general.enabled": "0"}), "risks", "kea_disable") == {"count": 1, "subnets": "10.99.0.0/24"}


@pytest.mark.asyncio
async def test_removing_an_interface_puts_a_subnet_without_a_known_interface_in_doubt(client, respx_mock, world):
    """Nothing says on which interface a relayed subnet is served, so taking any interface away is a risk for it (and leaving them alone is none)."""
    host_id, _ = await _firewall(client, respx_mock, "fw-k13d", enabled="1", interfaces=("opt1", "opt2"), **_relayed())
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1"})
    assert _param(plan, "risks", "kea_interface_removed") == {"count": 1, "subnets": "10.99.0.0/24"}
    same = await _plan(client, host_id, **{"general.interfaces": "opt1,opt2", "general.valid_lifetime": "7200"})
    assert "kea_interface_removed" not in _codes(same["risks"])


@pytest.mark.asyncio
async def test_a_subnet_that_names_its_interface_follows_that_interface_not_the_addresses(client, respx_mock, world):
    host_id, _ = await _firewall(client, respx_mock, "fw-k13e", enabled="1", interfaces=("opt1", "opt2"), **_relayed(interface="opt1"))
    assert "kea_interface_removed" not in _codes((await _plan(client, host_id, **{"general.interfaces": "opt1"}))["risks"]), "opt1 stays: the subnet is still served"
    assert _param(await _plan(client, host_id, **{"general.interfaces": "opt2"}), "risks", "kea_interface_removed") == {"count": 1, "subnets": "10.99.0.0/24"}


@pytest.mark.asyncio
async def test_the_address_of_opnexus_in_a_relayed_subnet_counts_when_kea_goes_off(client, respx_mock, world, opnexus_seen):
    host_id, _ = await _firewall(client, respx_mock, "fw-k13f", enabled="1", interfaces=("opt2",), subnets=_relayed()["subnets"], reservations={"rows": []})
    opnexus_seen["address"] = "10.99.0.5"
    plan = await _plan(client, host_id, **{"general.enabled": "0"})
    assert _param(plan, "risks", "dhcp_opnexus_address") == {"address": "10.99.0.5"}, "OPNexus itself would lose its lease"
    opnexus_seen["address"] = None
    assert "dhcp_opnexus_address_unknown" in _codes((await _plan(client, host_id, **{"general.enabled": "0"}))["risks"])


# ── the subnets could not be read (H2) ───────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("broken", ["subnets", "reservations"])
async def test_kea_sections_that_cannot_be_read_are_a_risk_when_something_could_stop(client, respx_mock, world, broken, opnexus_seen):
    over = {"subnets" if broken == "subnets" else "reservations": httpx.Response(500, text="boom")}
    host_id, _ = await _firewall(client, respx_mock, f"fw-k14{broken}", enabled="1", interfaces=("opt1", "opt2"), base=f"https://10.20.31.{41 + len(broken)}", **over)
    off = await _plan(client, host_id, **{"general.enabled": "0"})
    assert "kea_inventory_unknown" in _codes(off["risks"]) and "kea_leases_unknown" in _codes(off["warnings"]) and off["requires_acknowledgement"] is True
    removed = await _plan(client, host_id, **{"general.interfaces": "opt1"})
    assert "kea_inventory_unknown" in _codes(removed["risks"])
    assert "dhcp_opnexus_address_unknown" in _codes(off["risks"]) and "dhcp_opnexus_address_unknown" in _codes(removed["risks"]), "the address of OPNexus cannot be placed either"
    assert _codes(off["risks"]).count("dhcp_opnexus_address_unknown") == 1
    opnexus_seen["address"] = None          # and the address of OPNexus is not known either: still one entry
    unknown_twice = await _plan(client, host_id, **{"general.enabled": "0"})
    assert _codes(unknown_twice["risks"]).count("dhcp_opnexus_address_unknown") == 1
    quiet = await _plan(client, host_id, **{"general.valid_lifetime": "7200"})
    assert "kea_inventory_unknown" not in _codes(quiet["risks"]), "nothing can stop: no reason to be strict"
    assert "dhcp_opnexus_address_unknown" not in _codes(quiet["risks"])
    added = await _plan(client, host_id, **{"general.interfaces": "opt1,opt2,lan"})
    assert "kea_inventory_unknown" not in _codes(added["risks"])


@pytest.mark.asyncio
async def test_unreadable_kea_sections_are_no_risk_while_kea_is_off_already(client, respx_mock, world):
    host_id, _ = await _firewall(client, respx_mock, "fw-k14c", enabled="0", interfaces=("opt1",), base="https://10.20.31.50", subnets=httpx.Response(500, text="boom"))
    assert "kea_inventory_unknown" not in _codes((await _plan(client, host_id, **{"general.interfaces": "opt2"}))["risks"])


# ── the first address, the order of the interfaces, the reads at the same time ─────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_subnet_that_only_holds_a_loopback_address_is_not_named_in_the_reset(client, respx_mock, world):
    info = {**INFO, "rows": [*INFO["rows"], {"device": "lo0", "identifier": "lo0", "description": "Loopback", "status": "up", "is_physical": False, "mtu": "16384",
                                              "ipv4": [{"ipaddr": "127.0.0.1/8"}]}]}
    rows = {"rows": [*SUBNETS["rows"], {"uuid": "s5", "subnet": "127.0.0.0/8", "pools": "127.0.0.2-127.0.0.9", "description": "lo", "option_data_autocollect": "1"}]}
    host_id, _ = await _firewall(client, respx_mock, "fw-k15", subnets=rows, info=info)
    plan = await _plan(client, host_id, **{"general.valid_lifetime": "7200"})
    assert "127.0.0" not in _param(plan, "warnings", "kea_autocollect_reset")["subnets"]


@pytest.mark.asyncio
async def test_the_same_networks_in_another_order_are_no_change(client, respx_mock, world):
    host_id, fw = await _firewall(client, respx_mock, "fw-k16", enabled="1", interfaces=("lan", "opt1"))
    plan = (await _preview(client, host_id, kind="kea_settings", action="set", fields={"general.interfaces": "opt1, lan,opt1"})).json()
    assert plan["changes"] == [] and plan["can_execute"] is False, "a different order is the same set: no restart for nothing"
    plan = (await _preview(client, host_id, kind="kea_settings", action="set", fields={"general.interfaces": "opt2,opt1,lan"})).json()
    assert [(c["field"], c["before"], c["after"]) for c in plan["changes"]] == [("general.interfaces", "lan,opt1", "lan,opt1,opt2")]


@pytest.mark.asyncio
async def test_the_firewall_may_list_the_interfaces_in_its_own_order_without_that_being_a_change_or_a_failed_check(client, respx_mock, world):
    """The firewall lists them as its model does (lan, wan, opt1 ...): `wan,opt1` there is the set `opt1,wan` here."""
    host_id, fw = await _firewall(client, respx_mock, "fw-k16b", enabled="0", interfaces=("wan", "opt1"))
    same = (await _preview(client, host_id, kind="kea_settings", action="set", fields={"general.interfaces": "opt1,wan"})).json()
    assert same["changes"] == [], "the same two networks"
    change = {"kind": "kea_settings", "action": "set", "fields": {"general.interfaces": "wan,opt2,opt1"}}
    plan = (await _preview(client, host_id, **change)).json()
    assert [(c["field"], c["before"], c["after"]) for c in plan["changes"]] == [("general.interfaces", "opt1,wan", "opt1,opt2,wan")]
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    assert fw.posted == [{"dhcpv4": {"general": {"interfaces": "opt1,opt2,wan"}}}]


@pytest.mark.asyncio
async def test_the_execute_of_the_kea_settings_looks_twice_for_the_address_of_opnexus(client, respx_mock, world, opnexus_seen):
    """Live 1.44 (LD-2) for the Kea settings, which read the address through the same guard."""
    host_id, fw = await _firewall(client, respx_mock, "fw-k16c", enabled="1", interfaces=("wan", "opt1"))
    change = {"kind": "kea_settings", "action": "set", "fields": {"general.valid_lifetime": "7200"}}
    plan = (await _preview(client, host_id, **change)).json()
    asked = opnexus_seen["asked"]
    opnexus_seen["address"] = _answers(None, "203.0.113.200")
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200, done.text
    assert opnexus_seen["asked"] - asked == 2


def test_normalize_sorts_the_interfaces_and_leaves_everything_else_alone():
    assert kea_settings_guard.normalize({"general.interfaces": "opt1, lan,,opt1", "general.enabled": "1"}) == {"general.interfaces": "lan,opt1", "general.enabled": "1"}
    assert kea_settings_guard.normalize({"general.enabled": "1"}) == {"general.enabled": "1"}
    assert kea_settings_guard.normalize({"general.interfaces": ""}) == {"general.interfaces": ""}


@pytest.mark.asyncio
async def test_no_more_than_eight_subnets_are_read_at_the_same_time(monkeypatch):
    from app.schemas.network import NetKeaSubnet
    running, peak = [0], [0]

    async def get_item(host, kind, uuid):
        running[0] += 1
        peak[0] = max(peak[0], running[0])
        await asyncio.sleep(0.01)
        running[0] -= 1
        return {"subnet4": {"option_data": {}}}

    async def settings(host, kind, wanted):
        return {"general": {"enabled": "0", "interfaces": "", "fwrules": "1", "manual_config": "0"}}

    async def own(host):
        return None

    async def leases(host, backend, fresh):
        return [], True

    monkeypatch.setattr(kea_settings_guard.opnsense_client, "get_network_item", get_item)
    monkeypatch.setattr(kea_settings_guard.opnsense_client, "get_settings_item", settings)
    interfaces = [SimpleNamespace(identifier=f"opt{i}", addresses=[SimpleNamespace(address=f"10.1.{i}.1/24")]) for i in range(20)]
    subnets = [NetKeaSubnet(uuid=f"s{i}", subnet=f"10.1.{i}.0/24", pools="", routers="", dns_servers="", description="", option_data_autocollect=True) for i in range(20)]
    net = SimpleNamespace(interfaces=interfaces, kea_subnets=subnets, kea_reservations=[], dhcp_ranges=[], unavailable=[])
    ctx = await kea_settings_guard.read(SimpleNamespace(id="x"), {}, net=net, own_address=own, lease_read=leases)
    assert len(ctx["reset"]) == 20 and 1 < peak[0] <= kea_settings_guard.PARALLEL_READS


# ── the firewall rules ───────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("before,after,risk", [("1", "0", True), ("0", "0", False), ("0", "1", False), ("1", "1", False)])
async def test_the_firewall_rules_off_is_a_risk(client, respx_mock, world, before, after, risk):
    host_id, _ = await _firewall(client, respx_mock, f"fw-k6{before}{after}", fwrules=before, base=f"https://10.20.31.{10 + 2 * int(before) + int(after)}")
    plan = await _plan(client, host_id, **{"general.fwrules": after, "general.valid_lifetime": "7200"})
    assert ("kea_fwrules_off" in _codes(plan["risks"])) is risk


# ── the address of OPNexus ───────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_address_of_opnexus_in_a_subnet_that_stops_is_a_risk(client, respx_mock, world, opnexus_seen):
    host_id, _ = await _firewall(client, respx_mock, "fw-k7", enabled="1", interfaces=("opt1", "opt2"))
    opnexus_seen["address"] = "192.168.88.50"
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1"})
    assert _param(plan, "risks", "dhcp_opnexus_address") == {"address": "192.168.88.50"}, "s2 stops, and OPNexus is in it, though s2 has no reservation or lease"
    assert "kea_interface_removed" not in _codes(plan["risks"])
    opnexus_seen["address"] = "203.0.113.200"
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1"})
    assert "dhcp_opnexus_address" not in _codes(plan["risks"]) and "dhcp_opnexus_address_unknown" not in _codes(plan["risks"])
    opnexus_seen["address"] = "192.168.88.50"
    plan = await _plan(client, host_id, **{"general.interfaces": "opt1,opt2"})
    assert "dhcp_opnexus_address" not in _codes(plan["risks"]), "nothing stops"


@pytest.mark.asyncio
async def test_an_unknown_address_of_opnexus_is_a_risk_only_when_something_stops(client, respx_mock, world, opnexus_seen):
    host_id, _ = await _firewall(client, respx_mock, "fw-k7b", enabled="1", interfaces=("opt1", "opt2"))
    opnexus_seen["address"] = None
    assert "dhcp_opnexus_address_unknown" in _codes((await _plan(client, host_id, **{"general.enabled": "0"}))["risks"])
    assert "dhcp_opnexus_address_unknown" not in _codes((await _plan(client, host_id, **{"general.valid_lifetime": "7200"}))["risks"])


# ── F-5: the reset of the automatic subnets ──────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_autocollect_reset_lists_only_subnets_that_change(client, respx_mock, world):
    """s1 collects and the DMZ address lies in it: its routers, DNS and NTP become 192.168.77.1. s2 does not collect, s3 collects but no interface
    has an address in it: both stay as they are and are not named."""
    host_id, _ = await _firewall(client, respx_mock, "fw-k8")
    plan = await _plan(client, host_id, **{"general.valid_lifetime": "7200"})
    warning = _param(plan, "warnings", "kea_autocollect_reset")
    assert warning["count"] == 1
    assert warning["subnets"] == "192.168.77.0/24: routers 192.168.77.254 -> 192.168.77.1; DNS 192.168.77.253 -> 192.168.77.1; NTP 192.168.77.252 -> 192.168.77.1"
    assert "192.168.88" not in warning["subnets"] and "192.168.99" not in warning["subnets"]
    assert plan["requires_acknowledgement"] is False, "a warning, not a reason to confirm"


@pytest.mark.asyncio
async def test_a_subnet_that_already_holds_the_interface_address_is_not_named(client, respx_mock, world):
    host_id, _ = await _firewall(client, respx_mock, "fw-k8b")
    respx_mock.get(f"{MGMT}/api/kea/dhcpv4/getSubnet/s1").mock(return_value=httpx.Response(200, json={"subnet4": {"option_data": {
        "routers": "192.168.77.1", "domain_name_servers": "192.168.77.1", "ntp_servers": "192.168.77.1"}}}))
    plan = await _plan(client, host_id, **{"general.valid_lifetime": "7200"})
    assert "kea_autocollect_reset" not in _codes(plan["warnings"])
    respx_mock.get(f"{MGMT}/api/kea/dhcpv4/getSubnet/s1").mock(return_value=httpx.Response(200, json={"subnet4": {"option_data": {
        "routers": "192.168.77.1", "domain_name_servers": "192.168.77.1", "ntp_servers": ""}}}))
    plan = await _plan(client, host_id, **{"general.valid_lifetime": "7200"})
    assert _param(plan, "warnings", "kea_autocollect_reset")["subnets"] == "192.168.77.0/24: NTP - -> 192.168.77.1", "only the field that changes"


@pytest.mark.asyncio
async def test_every_save_resets_even_while_kea_is_off_and_whatever_is_saved(client, respx_mock, world):
    host_id, _ = await _firewall(client, respx_mock, "fw-k8c", enabled="0")
    for fields in ({"general.valid_lifetime": "7200"}, {"general.fwrules": "0"}, {"general.interfaces": "opt2"}):
        assert "kea_autocollect_reset" in _codes((await _plan(client, host_id, **fields))["warnings"]), fields


@pytest.mark.asyncio
async def test_a_subnet_that_cannot_be_read_is_named_with_a_question_mark_and_the_budget_is_kept(client, respx_mock, world, monkeypatch):
    host_id, _ = await _firewall(client, respx_mock, "fw-k8d")
    respx_mock.get(f"{MGMT}/api/kea/dhcpv4/getSubnet/s1").mock(return_value=httpx.Response(404, json={"errorMessage": "gone"}))
    plan = await _plan(client, host_id, **{"general.valid_lifetime": "7200"})
    assert _param(plan, "warnings", "kea_autocollect_reset")["subnets"] == "192.168.77.0/24: ? -> 192.168.77.1"
    monkeypatch.setattr(kea_settings_guard, "MAX_SUBNET_READS", 0)
    plan = await _plan(client, host_id, **{"general.valid_lifetime": "7200"})
    assert _param(plan, "warnings", "kea_autocollect_reset") == {"count": 1, "subnets": "(+1)"}, "not read, but still said: every save resets them"


@pytest.mark.asyncio
async def test_a_subnet_that_does_not_say_whether_it_collects_is_not_claimed(client, respx_mock, world):
    rows = {"rows": [{k: v for k, v in r.items() if k != "option_data_autocollect"} for r in SUBNETS["rows"]]}
    host_id, _ = await _firewall(client, respx_mock, "fw-k8e", subnets=rows)
    assert "kea_autocollect_reset" not in _codes((await _plan(client, host_id, **{"general.valid_lifetime": "7200"}))["warnings"])


# ── the rest: restart notice, receiver, the whole flow ───────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_every_change_says_that_the_service_restarts(client, respx_mock, world):
    host_id, _ = await _firewall(client, respx_mock, "fw-k9")
    plan = await _plan(client, host_id, **{"general.valid_lifetime": "7200"})
    assert _param(plan, "warnings", "dhcp_service_restart") == {"service": "kea"}


@pytest.mark.asyncio
async def test_on_the_receiving_node_of_a_kea_sync_pair_it_is_blocked(client, respx_mock, world):
    ids = await _pair(client, respx_mock, "k10")
    _syncs(respx_mock, PAIR["a"], "kea")
    Firewall(respx_mock, PAIR["a"])
    Firewall(respx_mock, PAIR["b"])
    plan = (await _preview(client, ids["b"], kind="kea_settings", action="set", fields={"general.valid_lifetime": "7200"})).json()
    assert {"code": "kea_ha_sync_target", "params": {"source": "fw-k101"}} in plan["blocks"] and plan["can_execute"] is False


@pytest.mark.asyncio
async def test_a_risky_change_runs_only_with_its_risks_confirmed_and_sends_only_the_changed_paths(client, respx_mock, world):
    host_id, fw = await _firewall(client, respx_mock, "fw-k11", enabled="1", interfaces=("opt1", "opt2"), fwrules="1")
    change = {"kind": "kea_settings", "action": "set", "fields": {"general.enabled": "0", "general.fwrules": "0"}}
    plan = (await _preview(client, host_id, **change)).json()
    assert {"kea_disable", "kea_fwrules_off"} <= set(_codes(plan["risks"])) and plan["can_execute"] is True
    unconfirmed = await _execute(client, host_id, plan["token"], **change)
    assert unconfirmed.status_code == 409 and unconfirmed.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED" and not fw.set.called and not fw.backup.called
    shown = sorted(set(_codes(plan["risks"])))
    done = await _execute(client, host_id, plan["token"], ack=True, risks=shown, **change)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    assert fw.posted == [{"dhcpv4": {"general": {"enabled": "0", "fwrules": "0"}}}]
    assert fw.backup.called and fw.reconfigure.called
    audit = await _audit(host_id)
    assert [e.status for e in audit] == ["started", "applied"] and audit[0].details["acknowledged_risks"] == shown
    assert audit[0].details["before"]["general.enabled"] == "1" and audit[0].details["after"] == {"general.enabled": "0", "general.fwrules": "0"}
    assert "manual_config" not in json.dumps(audit[0].details)


@pytest.mark.asyncio
async def test_a_change_that_became_risky_since_the_preview_is_stopped_at_the_execute(client, respx_mock, world):
    """The preview was clean; before the execute somebody put a reservation on the subnet: the execute judges again and asks."""
    rows = {"rows": [{"uuid": "s2", "subnet": "192.168.88.0/24", "pools": "192.168.88.100-192.168.88.150", "description": "guest", "option_data_autocollect": "0"}]}
    host_id, fw = await _firewall(client, respx_mock, "fw-k12", enabled="1", interfaces=("opt2",), subnets=rows, reservations={"rows": []})
    change = {"kind": "kea_settings", "action": "set", "fields": {"general.enabled": "0"}}
    plan = (await _preview(client, host_id, **change)).json()
    assert "kea_disable" not in _codes(plan["risks"])
    respx_mock.get(f"{MGMT}/api/kea/dhcpv4/searchReservation").mock(return_value=httpx.Response(200, json={"rows": [
        {"uuid": "k9", "subnet": "s2", "%subnet": "192.168.88.0/24", "ip_address": "192.168.88.120", "hw_address": "02:00:00:aa:bb:ee", "hostname": "new", "description": ""}]}))
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 409 and done.json()["detail"]["code"] in ("NETWORK_ACK_REQUIRED", "NETWORK_CHANGE_STALE") and not fw.set.called


# ── the verdicts as a pure function ──────────────────────────────────────────────────────────────────────────────────────────

def _ctx(**over):
    ctx = {"manual": False, "own_address": None, "subnets": [], "conflicts": [], "conflict_unknown": [], "reset": [], "reset_more": 0, "inventory_unknown": False,
           "conflict_inactive": []}
    ctx.update(over)
    return ctx


def _sub(text, interfaces, reservations=0, leases=0, own=False):
    return {"uuid": text, "text": text, "interfaces": list(interfaces), "reservations": reservations, "leases": leases, "own": own}


def _verdict(before, after, ctx):
    risks, warnings, blocks = [], [], []
    kea_settings_guard.assess({**{"general.enabled": "0", "general.interfaces": "", "general.fwrules": "1"}, **before},
                              {**{"general.enabled": "0", "general.interfaces": "", "general.fwrules": "1"}, **after}, ctx, risks, warnings, blocks)
    return _codes(risks), _codes(warnings), _codes(blocks)


def test_no_answer_of_the_reads_gives_no_verdict():
    assert _verdict({}, {"general.enabled": "1"}, None) == ([], [], []) and _verdict({}, {}, {}) == ([], [], [])


def test_the_verdicts_table():
    on = {"general.enabled": "1", "general.interfaces": "a,b"}
    one = [_sub("A", "a", reservations=1), _sub("B", "b")]
    # nothing is served before: nothing can stop
    assert _verdict({}, {"general.enabled": "1", "general.interfaces": "a"}, _ctx(subnets=one)) == ([], [], [])
    # off: only subnets with something to lose
    assert _verdict(on, {**on, "general.enabled": "0"}, _ctx(subnets=one)) == (["kea_disable"], [], [])
    assert _verdict(on, {**on, "general.enabled": "0"}, _ctx(subnets=[_sub("B", "b")])) == ([], [], [])
    assert _verdict(on, {**on, "general.enabled": "0"}, _ctx(subnets=[_sub("B", "b", leases=3)])) == (["kea_disable"], [], [])
    assert _verdict(on, {**on, "general.enabled": "0"}, _ctx(subnets=[_sub("B", "b", leases=None)])) == (["kea_disable"], ["kea_leases_unknown"], [])
    # an interface goes
    assert _verdict(on, {**on, "general.interfaces": "b"}, _ctx(subnets=one)) == (["kea_interface_removed"], [], [])
    assert _verdict(on, {**on, "general.interfaces": "a"}, _ctx(subnets=one)) == ([], [], [])
    # a subnet on two interfaces is served while one stays
    assert _verdict(on, {**on, "general.interfaces": "b"}, _ctx(subnets=[_sub("A", "ab", reservations=1)])) == ([], [], [])
    # Kea off judges EVERY subnet, also one that no interface address shows (relayed)
    assert _verdict(on, {**on, "general.enabled": "0"}, _ctx(subnets=[_sub("X", "", reservations=4)])) == (["kea_disable"], [], [])
    # an interface goes: a subnet without a known interface is in doubt, one that stays served is not
    assert _verdict(on, {**on, "general.interfaces": "b"}, _ctx(subnets=[_sub("X", "", reservations=4)])) == (["kea_interface_removed"], [], [])
    assert _verdict(on, {**on, "general.interfaces": "a,b,c"}, _ctx(subnets=[_sub("X", "", reservations=4)])) == ([], [], [])
    assert _verdict(on, {**on, "general.fwrules": "1"}, _ctx(subnets=[_sub("X", "", reservations=4)])) == ([], [], [])
    # the subnets could not be read
    unknown = _ctx(inventory_unknown=True)
    assert _verdict(on, {**on, "general.enabled": "0"}, unknown) == (["kea_inventory_unknown", "dhcp_opnexus_address_unknown"], ["kea_leases_unknown"], [])
    assert _verdict(on, {**on, "general.interfaces": "b"}, unknown) == (["kea_inventory_unknown", "dhcp_opnexus_address_unknown"], ["kea_leases_unknown"], [])
    assert _verdict(on, {**on, "general.interfaces": "a,b,c"}, unknown) == ([], [], [])
    assert _verdict({}, {"general.enabled": "1"}, unknown) == ([], [], []), "off before: nothing stops"
    assert _verdict(on, {**on, "general.enabled": "0"}, _ctx(inventory_unknown=True, subnets=[_sub("X", "", leases=None)])) == (
        ["kea_inventory_unknown", "dhcp_opnexus_address_unknown", "kea_disable"], ["kea_leases_unknown"], []), "the unknown leases are said once"
    both = _verdict(on, {**on, "general.enabled": "0"}, _ctx(inventory_unknown=True, subnets=[_sub("X", "", leases=None, own=None)]))
    assert both[0].count("dhcp_opnexus_address_unknown") == 1, "the address of OPNexus is in doubt once, whatever the two reasons"
    # a stopped service that is set up for the interface
    # rules
    assert _verdict({"general.fwrules": "1"}, {"general.fwrules": "0"}, _ctx()) == (["kea_fwrules_off"], [], [])
    assert _verdict({"general.fwrules": "0"}, {"general.fwrules": "0"}, _ctx()) == ([], [], [])
    # blocks, the unknown, the reset
    assert _verdict({}, {}, _ctx(manual=True)) == ([], [], ["kea_manual_config"])
    assert _verdict({}, {}, _ctx(dnsmasq_exclusive=True)) == ([], [], ["kea_blocked_by_dnsmasq"])
    assert _verdict({}, {}, _ctx(dnsmasq_exclusive=True, conflicts=[{"service": "dnsmasq", "interfaces": ["b"]}])) == ([], [], ["dhcp_service_conflict"]), "one block for one cause"
    assert _verdict({}, {}, _ctx(dnsmasq_exclusive=True, conflicts=[{"service": "ISC", "interfaces": ["b"]}])) == ([], [], ["kea_blocked_by_dnsmasq", "dhcp_service_conflict"])
    assert _verdict({}, {}, _ctx(conflicts=[{"service": "ISC", "interfaces": ["a"]}, {"service": "dnsmasq", "interfaces": ["b"]}])) == (
        [], [], ["dhcp_service_conflict", "dhcp_service_conflict"])
    assert _verdict({}, {}, _ctx(isc_exclusive=True)) == ([], [], ["kea_blocked_by_isc"])
    assert _verdict({}, {}, _ctx(isc_exclusive=True, conflicts=[{"service": "ISC", "interfaces": ["a"]}])) == ([], [], ["dhcp_service_conflict"]), "one block for one cause"
    assert _verdict({}, {}, _ctx(isc_exclusive=True, conflicts=[{"service": "dnsmasq", "interfaces": ["a"]}])) == ([], [], ["kea_blocked_by_isc", "dhcp_service_conflict"])
    assert _verdict({}, {}, _ctx(isc_exclusive=False, dnsmasq_exclusive=True)) == ([], [], ["kea_blocked_by_dnsmasq"])
    assert _verdict({}, {}, _ctx(conflict_unknown=["ISC"])) == (["dhcp_service_conflict_unknown"], [], [])
    assert _verdict({}, {}, _ctx(conflict_inactive=[{"service": "ISC", "interfaces": ["a"]}])) == (["dhcp_service_conflict_inactive"], [], [])
    assert _verdict({}, {}, _ctx(reset=[{"subnet": "A", "changes": "x"}])) == ([], ["kea_autocollect_reset"], [])


def test_the_address_of_opnexus_rule():
    on = {"general.enabled": "1", "general.interfaces": "a"}
    off = {**on, "general.enabled": "0"}
    mine = _ctx(own_address="192.0.2.9", subnets=[_sub("A", "a", own=True)])
    risks, warnings, blocks = [], [], []
    kea_settings_guard.assess(on, off, mine, risks, warnings, blocks)
    assert risks == [{"code": "dhcp_opnexus_address", "params": {"address": "192.0.2.9"}}]
    assert _verdict(on, off, _ctx(subnets=[_sub("A", "a", own=False)])) == ([], [], [])
    assert _verdict(on, off, _ctx(subnets=[_sub("A", "a", own=None)])) == (["dhcp_opnexus_address_unknown"], [], [])
    assert _verdict(on, on, _ctx(subnets=[_sub("A", "a", own=True)])) == ([], [], []), "nothing stops"


def test_the_reset_message_names_five_and_counts_the_rest():
    reset = [{"subnet": f"10.0.{i}.0/24", "changes": "NTP - -> 10.0.%d.1" % i} for i in range(7)]
    risks, warnings, blocks = [], [], []
    kea_settings_guard.assess({}, {}, _ctx(reset=reset, reset_more=3), risks, warnings, blocks)
    params = warnings[0]["params"]
    assert params["count"] == 10, "the seven read and the three that were not read"
    assert "10.0.4.0/24" in params["subnets"] and "10.0.5.0/24" not in params["subnets"] and params["subnets"].endswith(" (+5)"), "five named, five more"
    warnings.clear()
    kea_settings_guard.assess({}, {}, _ctx(reset=reset[:2]), risks, warnings, blocks)
    assert warnings[0]["params"]["count"] == 2 and "(+" not in warnings[0]["params"]["subnets"]


def test_a_stopped_but_set_up_isc_is_one_risk_unless_a_conflict_already_names_it():
    on = {"general.enabled": "1"}
    assert _verdict({}, on, _ctx(isc_idle=["wan", "opt1"])) == (["dhcp_isc_configured_inactive"], [], [])
    risks, _w, _b = [], [], []
    kea_settings_guard.assess({"general.enabled": "0"}, on, _ctx(isc_idle=["wan", "opt1"]), risks, _w, _b)
    assert risks == [{"code": "dhcp_isc_configured_inactive", "params": {"service": "Kea", "interfaces": "wan, opt1"}}]
    assert _verdict({}, on, _ctx(isc_idle=["wan"], conflict_inactive=[{"service": "ISC", "interfaces": ["opt1"]}])) == (["dhcp_service_conflict_inactive"], [], [])
    assert _verdict({}, on, _ctx(isc_idle=["wan"], conflicts=[{"service": "ISC", "interfaces": ["opt1"]}])) == ([], [], ["dhcp_service_conflict"])
    assert _verdict({}, on, _ctx(isc_idle=[])) == ([], [], [])
