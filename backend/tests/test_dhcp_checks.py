"""The DHCP check catalogue (1.44, WP-16): the pure function `dhcp_checks.evaluate` as a table of cases, and the route that feeds it.

Every check has a positive and a negative case. The patterns of DHCP design 1.4 (anonymised, rebuilt as data): a range outside the network of
its interface, every reservation inside the dynamic range (an info, never more), the same MAC address in two networks (no finding), the
objects of a switched-off service (named once, not checked). Nothing here uses a real address, MAC address or name."""
import logging
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.schemas.dhcp import DhcpInventory, DhcpServices, DhcpServiceState, IscConfig, IscInterface, IscStaticMap, NetLease
from app.schemas.network import NetAddress, NetDhcpHost, NetDhcpRange, NetInterface, NetKeaReservation, NetKeaSubnet, NetVip
from app.services import dhcp_checks, dhcp_leases, dhcp_service, network_service
from app.services.dhcp_checks import IDS, MAX_ITEMS, evaluate
from tests.opnsense_fixtures import load, load_text
from tests.test_api_tokens import _bearer, _make
from tests.test_dhcp_leases import _account, _everything_stored
from tests.test_dhcp_service import DNSMASQ, ISC, KEA, MISSING, SERVICES, _dnsmasq, _host, _isc, _kea, _services

NOW = datetime(2027, 1, 1, 12, 0, tzinfo=timezone.utc)
MAC_A, MAC_B, MAC_C = "00:00:5e:00:53:01", "00:00:5e:00:53:02", "00:00:5e:00:53:03"


# ── builders ─────────────────────────────────────────────────────────────────────────────────────────────────────

def _iface(identifier, *cidrs) -> NetInterface:
    return NetInterface(device=f"{identifier}0", identifier=identifier, description=identifier.upper(), status="up", enabled=True, is_physical=True,
                        mtu=None, mac=None, media=None, vlan_tag=None, vlan_parent=None, ipv4_type=None, ipv6_type=None,
                        addresses=[NetAddress(address=c) for c in cidrs])


def _state(enabled=True, installed=True) -> DhcpServiceState:
    return DhcpServiceState(installed=installed, enabled=enabled, running=enabled, interfaces=[])


def _services_of(dnsmasq=True, kea=False, isc=False) -> DhcpServices:
    """True = on, False = off, None = state unknown."""
    return DhcpServices(backend="dnsmasq", dnsmasq=_state(dnsmasq), kea=_state(kea), isc=_state(isc))


def _host_row(ip, mac="", name="host-a", uid=None) -> NetDhcpHost:
    return NetDhcpHost(uuid=uid or f"h-{ip or name}-{mac}", host=name, domain="", ip=ip, hwaddr=mac, lease_time="", description="")


def _range(start, end, interface="lan", uid=None) -> NetDhcpRange:
    return NetDhcpRange(uuid=uid or f"r-{start}", interface=interface, start_addr=start, end_addr=end, subnet_mask="", lease_time="", domain="",
                        nosync=False, description="")


def _subnet(subnet, pools="", uid=None, autocollect=None) -> NetKeaSubnet:
    return NetKeaSubnet(uuid=uid or f"s-{subnet}", subnet=subnet, pools=pools, routers="", dns_servers="", description="",
                        option_data_autocollect=autocollect)


def _reservation(ip, mac="", uid=None) -> NetKeaReservation:
    return NetKeaReservation(uuid=uid or f"k-{ip}", subnet="s", ip_address=ip, hw_address=mac, hostname="", description="")


def _smap(ip, mac="", hostname="host-x") -> IscStaticMap:
    return IscStaticMap(mac=mac, ipaddr=ip, hostname=hostname, description="", own_dns=False)


def _isc_if(key="lan", range_=("192.0.2.100", "192.0.2.199"), maps=(), enabled=True) -> IscInterface:
    return IscInterface(if_=key, enabled=enabled, range_from=range_[0] if range_ else "", range_to=range_[1] if range_ else "", default_lease=None,
                        max_lease=None, domain="", dns_servers=[], gateway="", staticmaps=list(maps))


def _inv(**over) -> DhcpInventory:
    base = dict(services=_services_of(), interfaces=[_iface("lan", "192.0.2.4/24")], isc_status="none", show_isc_assignments=True)
    base.update(over)
    return DhcpInventory(**base)


def _run(inv, leases=None, **kw) -> dict:
    found = evaluate(inv, leases, now=NOW, **kw)
    assert [f.id for f in found] == list(IDS)
    return {f.id: f for f in found}


def _lease(address, mac=MAC_C, expires=None, backend="dnsmasq", hostname="laptop-zz", held=True) -> NetLease:
    return NetLease(backend=backend, interface="LAN", address=address, mac=mac, vendor="", hostname=hostname, expires_at=expires,
                    kind="dynamic", online=None, held=held)


def _failed(found: dict) -> set[str]:
    return {i for i, f in found.items() if f.passed is False}


def _short(i: str) -> str:
    return "dhcp." + i


# ── shape ────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_an_empty_firewall_passes_every_check_except_the_leases_it_may_not_see():
    found = _run(_inv(services=_services_of(dnsmasq=False)))
    assert _failed(found) == set()
    # the two option checks (P2-14) have nothing to judge while Kea is not there
    lease_checks = (_short("reservation_lease_conflict"), _short("device_holds_other_address"))
    assert [(f.passed) for i, f in found.items() if i not in lease_checks] == [True] * 15
    for i in lease_checks:
        assert found[i].passed is None and found[i].params == {"reason": "needs_hosts_leases"}
    for name in ("option_unused", "boot_without_tftp"):
        assert found[_short(name)].passed is True and found[_short(name)].params == {"count": 0}


def test_severities_are_the_ones_of_the_plan():
    found = _run(_inv())
    assert {i: f.severity for i, f in found.items()} == {
        "dhcp.range_outside_interface_net": "warning", "dhcp.pool_outside_subnet": "error", "dhcp.range_overlap": "error",
        "dhcp.reservation_outside_subnet": "warning", "dhcp.reservation_in_pool": "info", "dhcp.reservation_lease_conflict": "warning",
        "dhcp.duplicate_mac_same_net": "error", "dhcp.duplicate_ip": "error", "dhcp.reservation_collides_interface_or_vip": "error",
        "dhcp.reservation_no_ip": "info", "dhcp.orphan_config": "info", "dhcp.kea_autocollect": "info",
        "dhcp.device_holds_other_address": "info",
        "dhcp.option_unused": "info", "dhcp.boot_without_tftp": "info", "dhcp.kea_and_dnsmasq": "error", "dhcp.isc_and_other": "error"}


def test_a_finding_is_a_plain_dict_of_id_severity_passed_params():
    f = evaluate(_inv(), [], now=NOW)[0].model_dump()
    assert set(f) == {"id", "severity", "passed", "params"}


# ── dhcp.kea_and_dnsmasq (live 1.44, LBC-1: both bind UDP port 67) ─────────────────────────────────────────────

def test_kea_and_dnsmasq_both_on_is_an_error_and_names_no_object():
    f = _run(_inv(services=_services_of(dnsmasq=True, kea=True)))["dhcp.kea_and_dnsmasq"]
    assert f.passed is False and f.severity == "error" and f.params == {"count": 1, "items": [{"service": "kea", "with": "dnsmasq"}]}
    assert IDS[-2:] == ("dhcp.kea_and_dnsmasq", "dhcp.isc_and_other"), "appended last: the order of the catalogue before it is unchanged"


@pytest.mark.parametrize("dnsmasq,kea", [(True, False), (False, True), (False, False)])
def test_one_service_or_none_passes(dnsmasq, kea):
    f = _run(_inv(services=_services_of(dnsmasq=dnsmasq, kea=kea)))["dhcp.kea_and_dnsmasq"]
    assert f.passed is True and f.params == {"count": 0}


@pytest.mark.parametrize("dnsmasq,kea", [(True, None), (None, True)])
def test_one_service_on_and_the_other_unknown_is_undecided(dnsmasq, kea):
    f = _run(_inv(services=_services_of(dnsmasq=dnsmasq, kea=kea)))["dhcp.kea_and_dnsmasq"]
    assert f.passed is None and f.params == {"reason": "unknown"}
    assert _run(_inv(services=_services_of(dnsmasq=False, kea=None)))["dhcp.kea_and_dnsmasq"].passed is True, "nothing is on for sure: nothing is found"


# ── dhcp.isc_and_other (live 1.44, LD-1: ISC holds UDP port 67 on every address) ──────────────────────────────

def test_isc_next_to_kea_or_dnsmasq_is_an_error_with_one_item_per_other_service():
    found = _run(_inv(services=_services_of(dnsmasq=False, kea=True, isc=True)))["dhcp.isc_and_other"]
    assert found.passed is False and found.severity == "error" and found.params == {"count": 1, "items": [{"service": "isc", "with": "kea"}]}
    found = _run(_inv(services=_services_of(dnsmasq=True, kea=False, isc=True)))["dhcp.isc_and_other"]
    assert found.params == {"count": 1, "items": [{"service": "isc", "with": "dnsmasq"}]}
    found = _run(_inv(services=_services_of(dnsmasq=True, kea=True, isc=True)))
    assert found["dhcp.isc_and_other"].params == {"count": 2, "items": [{"service": "isc", "with": "kea"}, {"service": "isc", "with": "dnsmasq"}]}
    assert found["dhcp.kea_and_dnsmasq"].passed is False, "the Kea/dnsmasq check is its own"


@pytest.mark.parametrize("dnsmasq,kea,isc", [(False, False, True), (True, False, False), (False, True, False), (False, False, False), (True, True, False)])
def test_isc_alone_or_without_isc_passes(dnsmasq, kea, isc):
    f = _run(_inv(services=_services_of(dnsmasq=dnsmasq, kea=kea, isc=isc)))["dhcp.isc_and_other"]
    assert f.passed is True and f.params == {"count": 0}


@pytest.mark.parametrize("dnsmasq,kea,isc", [(False, True, None), (None, False, True), (False, None, True), (True, False, None)])
def test_isc_and_another_service_where_one_state_is_unknown_is_undecided(dnsmasq, kea, isc):
    f = _run(_inv(services=_services_of(dnsmasq=dnsmasq, kea=kea, isc=isc)))["dhcp.isc_and_other"]
    assert f.passed is None and f.params == {"reason": "unknown"}
    assert _run(_inv(services=_services_of(dnsmasq=False, kea=False, isc=None)))["dhcp.isc_and_other"].passed is True, "nothing else is on for sure"
    assert _run(_inv(services=_services_of(dnsmasq=None, kea=False, isc=False)))["dhcp.isc_and_other"].passed is True, "ISC is off for sure"


# ── dhcp.range_outside_interface_net ────────────────────────────────────────────────────────────────────────────

def test_a_range_outside_the_network_of_its_interface_is_found():
    # test-fw-1/2 pattern: the lab LAN moved, the range stayed behind in the old network
    found = _run(_inv(dhcp_ranges=[_range("198.51.100.41", "198.51.100.245")]))
    f = found["dhcp.range_outside_interface_net"]
    assert f.passed is False and f.params["count"] == 1
    assert f.params["items"][0]["reason"] == "outside" and f.params["items"][0]["uuid"] == "r-198.51.100.41"
    assert _failed(found) == {"dhcp.range_outside_interface_net"}


def test_the_fixture_of_the_lab_firewall_is_found_and_its_ipv6_range_is_not_judged():
    rows = [network_service._dhcp_range(r) for r in load("dnsmasq_search_range")["rows"]]
    found = _run(_inv(dhcp_ranges=rows))
    assert found["dhcp.range_outside_interface_net"].params["count"] == 1      # the IPv4 range; "::1000 - ::2000" is not an IPv4 range


def test_a_range_inside_the_network_passes_and_the_edges_count_as_inside():
    for first, last in (("192.0.2.100", "192.0.2.199"), ("192.0.2.0", "192.0.2.255")):
        assert _run(_inv(dhcp_ranges=[_range(first, last)]))["dhcp.range_outside_interface_net"].passed is True
    assert _run(_inv(dhcp_ranges=[_range("192.0.2.100", "192.0.3.1")]))["dhcp.range_outside_interface_net"].passed is False


def test_a_range_on_an_interface_without_ipv4_or_unknown_is_found_as_such():
    inv = _inv(interfaces=[_iface("lan", "192.0.2.4/24"), _iface("opt1")], dhcp_ranges=[_range("198.51.100.10", "198.51.100.20", interface="opt1"),
                                                                                    _range("198.51.100.30", "198.51.100.40", interface="gone")])
    items = _run(inv)["dhcp.range_outside_interface_net"].params["items"]
    assert [i["reason"] for i in items] == ["no_ipv4", "no_ipv4"]


def test_an_isc_range_outside_its_interface_is_found():
    inv = _inv(services=_services_of(dnsmasq=False, isc=True), isc=IscConfig(interfaces=[_isc_if("lan", ("198.51.100.1", "198.51.100.9"))]), isc_status="ok")
    f = _run(inv)["dhcp.range_outside_interface_net"]
    assert f.passed is False and f.params["items"][0]["kind"] == "isc_range" and f.params["items"][0]["interface"] == "lan"
    inv = _inv(services=_services_of(dnsmasq=False, isc=True), isc=IscConfig(interfaces=[_isc_if("lan")]), isc_status="ok")
    assert _run(inv)["dhcp.range_outside_interface_net"].passed is True


def test_a_kea_subnet_outside_every_interface_network_is_found_and_one_inside_passes():
    inv = _inv(services=_services_of(dnsmasq=False, kea=True), kea_subnets=[_subnet("198.51.100.0/24")])
    assert _run(inv)["dhcp.range_outside_interface_net"].passed is False
    inv = _inv(services=_services_of(dnsmasq=False, kea=True), kea_subnets=[_subnet("192.0.2.0/24"), _subnet("192.0.2.128/25")])
    assert _run(inv)["dhcp.range_outside_interface_net"].passed is True


# ── dhcp.pool_outside_subnet ─────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("pools", ["192.0.2.100-192.0.2.150", "192.0.2.100 - 192.0.2.150", "192.0.2.128/25", "192.0.2.10-192.0.2.20\n192.0.2.30-192.0.2.40",
                                   "192.0.2.10-192.0.2.20,192.0.2.30-192.0.2.40", "", "not-a-pool"])
def test_a_pool_inside_its_subnet_passes(pools):
    inv = _inv(services=_services_of(dnsmasq=False, kea=True), kea_subnets=[_subnet("192.0.2.0/24", pools)])
    assert _run(inv)["dhcp.pool_outside_subnet"].passed is True


@pytest.mark.parametrize("pools", ["192.0.2.100-192.0.3.5", "198.51.100.1-198.51.100.9", "198.51.100.0/24", "192.0.2.10-192.0.2.20\n198.51.100.1-198.51.100.9"])
def test_a_pool_outside_its_subnet_is_an_error(pools):
    inv = _inv(services=_services_of(dnsmasq=False, kea=True), kea_subnets=[_subnet("192.0.2.0/24", pools, uid="sub1")])
    f = _run(inv)["dhcp.pool_outside_subnet"]
    assert f.passed is False and f.severity == "error" and f.params["count"] == 1 and f.params["items"][0]["uuid"] == "sub1"


# ── dhcp.range_overlap ───────────────────────────────────────────────────────────────────────────────────────────

def test_two_dnsmasq_ranges_that_overlap_are_an_error_and_adjacent_ones_are_not():
    f = _run(_inv(dhcp_ranges=[_range("192.0.2.10", "192.0.2.50", uid="a"), _range("192.0.2.50", "192.0.2.90", uid="b")]))["dhcp.range_overlap"]
    assert f.passed is False and (f.params["items"][0]["a"]["uuid"], f.params["items"][0]["b"]["uuid"]) == ("a", "b")
    assert _run(_inv(dhcp_ranges=[_range("192.0.2.10", "192.0.2.49"), _range("192.0.2.50", "192.0.2.90")]))["dhcp.range_overlap"].passed is True


def test_ranges_of_different_services_overlap_too():
    inv = _inv(services=_services_of(dnsmasq=True, kea=True, isc=True), dhcp_ranges=[_range("192.0.2.100", "192.0.2.150", uid="d")],
               kea_subnets=[_subnet("192.0.2.0/24", "192.0.2.140-192.0.2.180", uid="k")],
               isc=IscConfig(interfaces=[_isc_if("lan", ("192.0.2.170", "192.0.2.199"))]), isc_status="ok")
    pairs = {(i["a"]["service"], i["b"]["service"]) for i in _run(inv)["dhcp.range_overlap"].params["items"]}
    assert pairs == {("dnsmasq", "kea"), ("kea", "isc")}


def test_a_range_of_a_switched_off_service_overlaps_nothing():
    inv = _inv(services=_services_of(dnsmasq=True, kea=False), dhcp_ranges=[_range("192.0.2.100", "192.0.2.150")],
               kea_subnets=[_subnet("192.0.2.0/24", "192.0.2.140-192.0.2.180")])
    assert _run(inv)["dhcp.range_overlap"].passed is True


# ── dhcp.reservation_outside_subnet ─────────────────────────────────────────────────────────────────────────────

def test_a_dnsmasq_or_isc_reservation_outside_every_network_is_a_warning_and_kea_is_left_to_the_firewall():
    inv = _inv(services=_services_of(dnsmasq=True, kea=True, isc=True), dhcp_hosts=[_host_row("198.51.100.5", MAC_A, uid="h")],
               kea_reservations=[_reservation("198.51.100.6", MAC_B)],
               isc=IscConfig(interfaces=[_isc_if("lan", maps=[_smap("198.51.100.7", MAC_C)])]), isc_status="ok")
    f = _run(inv)["dhcp.reservation_outside_subnet"]
    assert f.passed is False and f.severity == "warning" and {i["service"] for i in f.params["items"]} == {"dnsmasq", "isc"}


def test_a_reservation_inside_a_network_or_without_an_address_passes():
    inv = _inv(dhcp_hosts=[_host_row("192.0.2.5", MAC_A), _host_row("", MAC_B, name="only-a-name"), _host_row("2001:db8::5", MAC_C)])
    assert _run(inv)["dhcp.reservation_outside_subnet"].passed is True


# ── dhcp.reservation_in_pool ─────────────────────────────────────────────────────────────────────────────────────

def test_every_reservation_inside_the_dynamic_range_is_only_a_note():
    # the prod pattern: 24 of 24 static assignments lie inside the dynamic range
    maps = [_smap(f"192.0.2.{100 + i}", f"00:00:5e:00:53:{i:02x}") for i in range(24)]
    inv = _inv(services=_services_of(dnsmasq=False, isc=True), isc=IscConfig(interfaces=[_isc_if("lan", ("192.0.2.100", "192.0.2.199"), maps)]), isc_status="ok")
    found = _run(inv)
    f = found["dhcp.reservation_in_pool"]
    assert f.passed is False and f.severity == "info" and f.params["count"] == 24 and f.params["of"] == 24
    assert len(f.params["items"]) == MAX_ITEMS and f.params["more"] == 4
    assert _failed(found) == {"dhcp.reservation_in_pool"}


def test_a_reservation_outside_every_pool_passes_and_the_edges_are_inside():
    inv = _inv(dhcp_ranges=[_range("192.0.2.100", "192.0.2.199")], dhcp_hosts=[_host_row("192.0.2.99", MAC_A), _host_row("192.0.2.200", MAC_B)])
    assert _run(inv)["dhcp.reservation_in_pool"].passed is True
    inv = _inv(dhcp_ranges=[_range("192.0.2.100", "192.0.2.199")], dhcp_hosts=[_host_row("192.0.2.100", MAC_A), _host_row("192.0.2.199", MAC_B)])
    assert _run(inv)["dhcp.reservation_in_pool"].params["count"] == 2


def test_a_kea_reservation_in_a_kea_pool_is_found():
    inv = _inv(services=_services_of(dnsmasq=False, kea=True), kea_subnets=[_subnet("192.0.2.0/24", "192.0.2.100-192.0.2.150")],
               kea_reservations=[_reservation("192.0.2.120", MAC_A, uid="k1"), _reservation("192.0.2.20", MAC_B)])
    f = _run(inv)["dhcp.reservation_in_pool"]
    assert f.params["count"] == 1 and f.params["of"] == 2 and f.params["items"][0]["uuid"] == "k1"


# ── dhcp.reservation_lease_conflict ──────────────────────────────────────────────────────────────────────────────

def _with_reservation() -> DhcpInventory:
    return _inv(dhcp_hosts=[_host_row("192.0.2.120", MAC_A, uid="res1")])


def test_without_leases_the_conflict_check_is_undecided_with_the_reason():
    f = _run(_with_reservation(), None)["dhcp.reservation_lease_conflict"]
    assert f.passed is None and f.params == {"reason": "needs_hosts_leases"}
    f = _run(_with_reservation(), None, leases_reason="throttled")["dhcp.reservation_lease_conflict"]
    assert f.passed is None and f.params == {"reason": "throttled"}


def test_a_lease_of_another_device_on_the_reserved_address_is_a_conflict_without_the_lease_in_the_finding():
    f = _run(_with_reservation(), [_lease("192.0.2.120", MAC_C, backend="kea")])["dhcp.reservation_lease_conflict"]
    assert f.passed is False and f.params["count"] == 1
    item = f.params["items"][0]
    assert (item["uuid"], item["address"], item["lease_service"]) == ("res1", "192.0.2.120", "kea")
    assert MAC_C not in f.model_dump_json() and "laptop-zz" not in f.model_dump_json()


def test_the_lease_of_the_reserved_device_itself_expired_or_nameless_leases_are_no_conflict():
    inv = _with_reservation()
    for lease in (_lease("192.0.2.120", MAC_A), _lease("192.0.2.120", MAC_A.upper()), _lease("192.0.2.120", MAC_C, expires=NOW - timedelta(seconds=1)),
                  _lease("192.0.2.120", ""), _lease("192.0.2.121", MAC_C)):
        assert _run(inv, [lease])["dhcp.reservation_lease_conflict"].passed is True, lease
    assert _run(inv, [_lease("192.0.2.120", MAC_C, expires=NOW + timedelta(hours=1))])["dhcp.reservation_lease_conflict"].passed is False
    assert _run(inv, [_lease("192.0.2.120", MAC_C, expires=None)])["dhcp.reservation_lease_conflict"].passed is False


def test_a_reservation_without_a_mac_address_cannot_conflict():
    inv = _inv(dhcp_hosts=[_host_row("192.0.2.120", "")])
    assert _run(inv, [_lease("192.0.2.120", MAC_C)])["dhcp.reservation_lease_conflict"].passed is True


def test_an_incomplete_lease_list_decides_only_when_it_found_something():
    inv = _with_reservation()
    f = _run(inv, [], leases_partial=True, leases_reason="leases_unavailable")["dhcp.reservation_lease_conflict"]
    assert f.passed is None and f.params == {"reason": "leases_unavailable"}
    assert _run(inv, [_lease("192.0.2.120")], leases_partial=True, leases_reason="leases_unavailable")["dhcp.reservation_lease_conflict"].passed is False


def test_a_row_that_only_shows_an_isc_assignment_is_no_lease_and_no_conflict():
    """Live (L-A1): ISC lists its static assignments next to the leases; such a row (no `binding`) holds nothing."""
    inv = _with_reservation()
    assert _run(inv, [_lease("192.0.2.120", MAC_C, backend="isc", held=False)])["dhcp.reservation_lease_conflict"].passed is True
    assert _run(inv, [_lease("192.0.2.120", MAC_C, backend="isc")])["dhcp.reservation_lease_conflict"].passed is False


# ── dhcp.device_holds_other_address (hint: the other way round) ──────────────────────────────────────────────────

OTHER = "dhcp.device_holds_other_address"


def test_a_reserved_device_that_holds_another_address_is_a_hint_without_the_lease_in_the_finding():
    """Live (L-A1): the device with the reservation on .30 kept the lease on .100: reservation_lease_conflict says nothing (nobody else holds .30)."""
    inv = _inv(dhcp_hosts=[_host_row("192.0.2.30", MAC_A, uid="res1")])
    found = _run(inv, [_lease("192.0.2.100", MAC_A, backend="isc")])
    assert found["dhcp.reservation_lease_conflict"].passed is True
    f = found[OTHER]
    assert f.passed is False and f.severity == "info" and f.params["count"] == 1
    item = f.params["items"][0]
    assert (item["uuid"], item["address"], item["lease_service"]) == ("res1", "192.0.2.30", "isc")
    assert MAC_A not in f.model_dump_json() and "laptop-zz" not in f.model_dump_json() and "192.0.2.100" not in f.model_dump_json()


def test_the_hint_is_not_given_when_the_device_holds_its_reserved_address_or_none_of_its_own():
    inv = _inv(dhcp_hosts=[_host_row("192.0.2.30", MAC_A)])
    for lease in (_lease("192.0.2.30", MAC_A), _lease("192.0.2.30", MAC_A.upper()), _lease("192.0.2.100", MAC_C),          # its own / the same device in capitals / someone else
                  _lease("192.0.2.100", MAC_A, expires=NOW - timedelta(seconds=1)), _lease("192.0.2.100", ""),                # expired / a lease without MAC
                  _lease("192.0.2.100", MAC_A, backend="isc", held=False)):                                                 # an ISC row of the configuration
        assert _run(inv, [lease])[OTHER].passed is True, lease
    assert _run(inv, [_lease("192.0.2.100", MAC_A, expires=NOW + timedelta(hours=1))])[OTHER].passed is False
    assert _run(inv, [_lease("192.0.2.100", MAC_A, expires=None)])[OTHER].passed is False


def test_a_device_with_two_reservations_or_a_lease_in_another_network_is_no_hint():
    two = _inv(dhcp_hosts=[_host_row("192.0.2.30", MAC_A), _host_row("192.0.2.31", MAC_A)])
    assert _run(two, [_lease("192.0.2.31", MAC_A)])[OTHER].passed is True                       # it holds one of its reserved addresses
    nets = _inv(interfaces=[_iface("lan", "192.0.2.4/24"), _iface("opt1", "198.51.100.4/24")], dhcp_hosts=[_host_row("192.0.2.30", MAC_A)])
    assert _run(nets, [_lease("198.51.100.77", MAC_A)])[OTHER].passed is True                    # a device in two networks, reserved in one
    assert _run(nets, [_lease("192.0.2.77", MAC_A)])[OTHER].passed is False
    unknown = _inv(dhcp_hosts=[_host_row("203.0.113.30", MAC_A)])                                # a reservation outside every network: no network to compare
    assert _run(unknown, [_lease("203.0.113.77", MAC_A)])[OTHER].passed is True


def test_the_hint_without_leases_or_with_an_incomplete_list_is_undecided_like_the_conflict_check():
    inv = _inv(dhcp_hosts=[_host_row("192.0.2.30", MAC_A)])
    f = _run(inv, None, leases_reason="throttled")[OTHER]
    assert f.passed is None and f.params == {"reason": "throttled"}
    f = _run(inv, [], leases_partial=True, leases_reason="leases_unavailable")[OTHER]
    assert f.passed is None and f.params == {"reason": "leases_unavailable"}
    assert _run(inv, [_lease("192.0.2.100", MAC_A)], leases_partial=True, leases_reason="leases_unavailable")[OTHER].passed is False


# ── dhcp.duplicate_mac_same_net ──────────────────────────────────────────────────────────────────────────────────

def test_the_same_mac_twice_in_one_network_is_an_error():
    inv = _inv(dhcp_hosts=[_host_row("192.0.2.5", MAC_A, uid="x"), _host_row("192.0.2.6", MAC_A.upper(), uid="y")])
    f = _run(inv)["dhcp.duplicate_mac_same_net"]
    assert f.passed is False and f.params["items"][0]["interface"] == "lan" and f.params["items"][0]["n"] == 2
    assert MAC_A not in f.model_dump_json() and MAC_A.upper() not in f.model_dump_json()


def test_the_same_mac_in_two_networks_is_a_device_in_two_networks_and_no_finding():
    # the prod pattern: three MACs on two interfaces each
    inv = _inv(services=_services_of(dnsmasq=False, isc=True), interfaces=[_iface("lan", "192.0.2.4/24"), _iface("opt1", "198.51.100.4/24")],
               isc=IscConfig(interfaces=[_isc_if("lan", maps=[_smap("192.0.2.50", MAC_A)]), _isc_if("opt1", maps=[_smap("198.51.100.50", MAC_A)])]), isc_status="ok")
    assert _run(inv)["dhcp.duplicate_mac_same_net"].passed is True
    inv = _inv(interfaces=[_iface("lan", "192.0.2.4/24"), _iface("opt1", "198.51.100.4/24")],
               dhcp_hosts=[_host_row("192.0.2.5", MAC_A), _host_row("198.51.100.5", MAC_A)])
    assert _run(inv)["dhcp.duplicate_mac_same_net"].passed is True


def test_the_mac_is_compared_across_spellings_and_inside_a_list_and_across_services():
    inv = _inv(services=_services_of(dnsmasq=True, isc=True), dhcp_hosts=[_host_row("192.0.2.5", "00-00-5E-00-53-01"), _host_row("192.0.2.7", f"{MAC_B},{MAC_A}")],
               isc=IscConfig(interfaces=[_isc_if("lan", maps=[_smap("192.0.2.8", MAC_A)])]), isc_status="ok")
    f = _run(inv)["dhcp.duplicate_mac_same_net"]
    assert f.passed is False and f.params["items"][0]["n"] == 3


def test_a_mac_without_a_known_network_is_no_finding():
    inv = _inv(dhcp_hosts=[_host_row("198.51.100.5", MAC_A), _host_row("198.51.100.6", MAC_A), _host_row("", MAC_A)])
    assert _run(inv)["dhcp.duplicate_mac_same_net"].passed is True


# ── dhcp.duplicate_ip ────────────────────────────────────────────────────────────────────────────────────────────

def test_the_same_address_twice_is_an_error_also_across_services():
    inv = _inv(services=_services_of(dnsmasq=True, isc=True), dhcp_hosts=[_host_row("192.0.2.5", MAC_A)],
               isc=IscConfig(interfaces=[_isc_if("lan", maps=[_smap("192.0.2.5", MAC_B)])]), isc_status="ok")
    f = _run(inv)["dhcp.duplicate_ip"]
    assert f.passed is False and f.params["items"][0]["n"] == 2
    assert {f.params["items"][0]["a"]["service"], f.params["items"][0]["b"]["service"]} == {"dnsmasq", "isc"}
    inv = _inv(dhcp_hosts=[_host_row("192.0.2.5", MAC_A), _host_row("192.0.2.6", MAC_B)])
    assert _run(inv)["dhcp.duplicate_ip"].passed is True


# ── dhcp.reservation_collides_interface_or_vip ──────────────────────────────────────────────────────────────────

def test_a_reservation_on_an_address_of_the_firewall_or_a_vip_is_an_error():
    vip = NetVip(uuid="v", interface="lan", interface_label="LAN", mode="carp", address="192.0.2.1/24", vhid="1", advbase="1", advskew="0", description="")
    inv = _inv(vips=[vip], dhcp_hosts=[_host_row("192.0.2.4", MAC_A, uid="own"), _host_row("192.0.2.1", MAC_B, uid="vip"), _host_row("192.0.2.9", MAC_C)])
    items = {i["uuid"]: i["own"] for i in _run(inv)["dhcp.reservation_collides_interface_or_vip"].params["items"]}
    assert items == {"own": "interface", "vip": "vip"}


def test_a_range_that_contains_an_address_of_the_firewall_is_an_error_and_one_that_does_not_passes():
    f = _run(_inv(dhcp_ranges=[_range("192.0.2.1", "192.0.2.50", uid="wide")]))["dhcp.reservation_collides_interface_or_vip"]
    assert f.passed is False and f.params["items"][0]["address"] == "192.0.2.4" and f.params["items"][0]["uuid"] == "wide"
    assert _run(_inv(dhcp_ranges=[_range("192.0.2.5", "192.0.2.50")]))["dhcp.reservation_collides_interface_or_vip"].passed is True


# ── dhcp.reservation_no_ip ───────────────────────────────────────────────────────────────────────────────────────

def test_a_reservation_that_names_no_address_is_a_note():
    inv = _inv(services=_services_of(dnsmasq=True, isc=True), dhcp_hosts=[_host_row("", MAC_A, uid="n")],
               isc=IscConfig(interfaces=[_isc_if("lan", maps=[_smap("", MAC_B)])]), isc_status="ok")
    f = _run(inv)["dhcp.reservation_no_ip"]
    assert f.passed is False and f.severity == "info" and f.params["count"] == 2
    assert _run(_inv(dhcp_hosts=[_host_row("192.0.2.5", MAC_A), _host_row("2001:db8::5", MAC_B)]))["dhcp.reservation_no_ip"].passed is True


# ── dhcp.orphan_config ───────────────────────────────────────────────────────────────────────────────────────────

def test_the_objects_of_a_switched_off_service_are_named_once_and_not_checked():
    # prod secondary: dnsmasq off with two ranges outside the network of their interface
    inv = _inv(services=_services_of(dnsmasq=False), dhcp_ranges=[_range("198.51.100.10", "198.51.100.20"), _range("198.51.100.30", "198.51.100.40")],
               dhcp_hosts=[_host_row("198.51.100.5", MAC_A)])
    found = _run(inv)
    assert found["dhcp.orphan_config"].passed is False
    assert found["dhcp.orphan_config"].params["items"] == [{"service": "dnsmasq", "ranges": 2, "reservations": 1}]
    assert _failed(found) == {"dhcp.orphan_config"}


def test_a_service_that_is_on_or_unknown_has_no_orphans_and_is_checked():
    inv = _inv(services=_services_of(dnsmasq=None), dhcp_ranges=[_range("198.51.100.10", "198.51.100.20")])
    found = _run(inv)
    assert found["dhcp.orphan_config"].passed is True and found["dhcp.range_outside_interface_net"].passed is False
    assert _run(_inv(dhcp_ranges=[_range("192.0.2.10", "192.0.2.20")]))["dhcp.orphan_config"].passed is True


def test_kea_and_isc_orphans_and_hosts_without_a_mac_do_not_count_for_dnsmasq():
    inv = _inv(services=_services_of(dnsmasq=False, kea=False, isc=False), kea_subnets=[_subnet("192.0.2.0/24")], kea_reservations=[_reservation("192.0.2.5", MAC_A)],
               dhcp_hosts=[_host_row("192.0.2.9", "")], isc=IscConfig(interfaces=[_isc_if("lan", maps=[_smap("192.0.2.50", MAC_B)]), _isc_if("opt1", enabled=False)]), isc_status="ok")
    items = _run(inv)["dhcp.orphan_config"].params["items"]
    assert items == [{"service": "kea", "ranges": 1, "reservations": 1}, {"service": "isc", "ranges": 1, "reservations": 1}]


def test_an_isc_section_of_an_interface_that_is_gone_is_named_with_its_old_name_whether_isc_is_on_or_off():
    """1.46 (LE-9): OPNsense keeps the DHCP section of the old ISC server when its interface is deleted."""
    isc = IscConfig(interfaces=[_isc_if("lan"), _isc_if("opt1", maps=[_smap("198.51.100.50", MAC_B)]), _isc_if("opt2", enabled=False)])
    for services in (_services_of(isc=True), _services_of(isc=False)):
        found = _run(_inv(services=services, isc=isc, isc_status="ok"))["dhcp.orphan_config"]
        gone = [i for i in found.params["items"] if i.get("interfaces")]
        assert found.passed is False and gone == [{"service": "isc", "ranges": 1, "reservations": 1, "interfaces": "opt1"}], found.params
    # an ISC server that is off: the sections of interfaces that exist are the ones counted as before, the gone one is not counted twice
    off = _run(_inv(services=_services_of(isc=False), isc=isc, isc_status="ok"))["dhcp.orphan_config"].params["items"]
    assert off == [{"service": "isc", "ranges": 1, "reservations": 0}, {"service": "isc", "ranges": 1, "reservations": 1, "interfaces": "opt1"}]


def test_no_section_is_called_gone_when_the_interface_list_or_the_isc_configuration_is_missing():
    isc = IscConfig(interfaces=[_isc_if("opt1")])
    assert _run(_inv(services=_services_of(isc=True), interfaces=[], isc=isc, isc_status="ok"))["dhcp.orphan_config"].passed is True
    assert _run(_inv(services=_services_of(isc=True), isc=None, isc_status="unavailable"))["dhcp.orphan_config"].passed is True
    assert _run(_inv(services=_services_of(isc=True), isc=IscConfig(interfaces=[_isc_if("lan")]), isc_status="ok"))["dhcp.orphan_config"].passed is True


# ── dhcp.kea_autocollect ─────────────────────────────────────────────────────────────────────────────────────────

def test_a_subnet_that_collects_options_is_a_note_one_that_does_not_passes_and_a_missing_answer_is_undecided():
    kea = _services_of(dnsmasq=False, kea=True)
    f = _run(_inv(services=kea, kea_subnets=[_subnet("192.0.2.0/24", autocollect=True, uid="c"), _subnet("198.51.100.0/24", autocollect=False)]))["dhcp.kea_autocollect"]
    assert f.passed is False and f.params["count"] == 1 and f.params["items"][0]["uuid"] == "c"
    assert _run(_inv(services=kea, kea_subnets=[_subnet("192.0.2.0/24", autocollect=False)]))["dhcp.kea_autocollect"].passed is True
    f = _run(_inv(services=kea, kea_subnets=[_subnet("192.0.2.0/24", autocollect=None)]))["dhcp.kea_autocollect"]
    assert f.passed is None and f.params == {"reason": "field_unknown"}
    assert _run(_inv(services=_services_of(dnsmasq=False, kea=False), kea_subnets=[_subnet("192.0.2.0/24", autocollect=True)]))["dhcp.kea_autocollect"].passed is True


# ── dhcp.option_unused / dhcp.boot_without_tftp (P2-14) ─────────────────────────────────────────────────────────

def _kea_on(**over):
    return _inv(services=_services_of(dnsmasq=False, kea=True), **over)


def test_with_kea_on_the_option_checks_are_undecided_until_the_route_has_read_them():
    found = _run(_kea_on())
    for name in ("option_unused", "boot_without_tftp"):
        assert found[_short(name)].passed is None and found[_short(name)].params == {"reason": "not_read"}


def test_the_option_checks_report_what_the_route_read():
    from app.services.dhcp_option_checks import OptionChecks
    opts = OptionChecks(unused=[{"service": "kea", "kind": "kea_option", "uuid": "o1", "text": "tftp"}], boot=[{"service": "kea", "kind": "kea_subnet", "uuid": "s1", "text": "192.0.2.0/24"}])
    found = _run(_kea_on(), options=opts)
    assert found["dhcp.option_unused"].passed is False and found["dhcp.option_unused"].params["count"] == 1
    assert found["dhcp.option_unused"].params["items"][0]["uuid"] == "o1"
    assert found["dhcp.boot_without_tftp"].passed is False and found["dhcp.boot_without_tftp"].params["items"][0]["kind"] == "kea_subnet"
    assert found["dhcp.option_unused"].severity == found["dhcp.boot_without_tftp"].severity == "info"


def test_clean_option_facts_pass_and_unknown_ones_stay_undecided_with_their_reason():
    from app.services.dhcp_option_checks import OptionChecks
    found = _run(_kea_on(), options=OptionChecks(unused=[], boot=[]))
    assert found["dhcp.option_unused"].passed is True and found["dhcp.boot_without_tftp"].passed is True
    found = _run(_kea_on(), options=OptionChecks(unused=None, unused_reason="refs_incomplete", boot=None, boot_reason="section_unavailable"))
    assert found["dhcp.option_unused"].passed is None and found["dhcp.option_unused"].params == {"reason": "refs_incomplete"}
    assert found["dhcp.boot_without_tftp"].passed is None and found["dhcp.boot_without_tftp"].params == {"reason": "section_unavailable"}
    found = _run(_kea_on(), options=OptionChecks(unused=None, boot=None))
    assert found["dhcp.option_unused"].params == {"reason": "unknown"}


def test_the_option_checks_do_not_judge_a_switched_off_or_missing_kea():
    from app.services.dhcp_option_checks import OptionChecks
    opts = OptionChecks(unused=[{"service": "kea", "kind": "kea_option", "uuid": "o1", "text": "x"}], boot=[{"service": "kea", "kind": "kea_subnet", "uuid": "s1", "text": "x"}])
    for given in (opts, None):
        found = _run(_inv(services=_services_of(dnsmasq=True, kea=False)), options=given)
        for name in ("dhcp.option_unused", "dhcp.boot_without_tftp"):
            assert found[name].passed is True and found[name].params == {"count": 0}, name
    # a Kea whose state is not known is judged (it may be on)
    found = _run(_inv(services=_services_of(dnsmasq=True, kea=None)), options=opts)
    assert found["dhcp.option_unused"].passed is False


# ── what could not be read ───────────────────────────────────────────────────────────────────────────────────────

def test_a_section_that_could_not_be_read_makes_its_checks_undecided_not_passed():
    found = _run(_inv(unavailable=["dhcp_hosts"]))
    assert found["dhcp.duplicate_ip"].passed is None and found["dhcp.duplicate_ip"].params == {"reason": "section_unavailable", "sections": ["dhcp_hosts"]}
    assert found["dhcp.range_overlap"].passed is True and found["dhcp.pool_outside_subnet"].passed is True      # these do not need it
    assert found["dhcp.reservation_collides_interface_or_vip"].passed is None


def test_a_finding_stands_even_when_another_section_could_not_be_read():
    inv = _inv(unavailable=["kea_subnets"], services=_services_of(dnsmasq=True, kea=None), dhcp_ranges=[_range("198.51.100.1", "198.51.100.9")])
    assert _run(inv)["dhcp.range_outside_interface_net"].passed is False


def test_a_section_of_a_service_that_is_off_or_not_installed_is_not_missed():
    off = _inv(unavailable=["kea_subnets", "kea_reservations"], services=DhcpServices(backend="dnsmasq", dnsmasq=_state(True), kea=_state(False), isc=_state(False, installed=False)))
    assert _run(off)["dhcp.pool_outside_subnet"].passed is True
    gone = _inv(unavailable=["kea_subnets"], services=DhcpServices(backend="dnsmasq", dnsmasq=_state(True), kea=_state(None, installed=False), isc=_state(False)))
    assert _run(gone)["dhcp.pool_outside_subnet"].passed is True
    unknown = _inv(unavailable=["kea_subnets"], services=DhcpServices(backend="dnsmasq", dnsmasq=_state(True), kea=_state(None), isc=_state(False)))
    assert _run(unknown)["dhcp.pool_outside_subnet"].passed is None


def test_an_isc_configuration_that_could_not_be_read_leaves_the_isc_checks_undecided():
    inv = _inv(services=_services_of(dnsmasq=False, isc=True), isc_status="throttled", unavailable=["isc"])
    found = _run(inv)
    assert found["dhcp.duplicate_ip"].passed is None and found["dhcp.duplicate_ip"].params["sections"] == ["isc"]


def test_a_failed_service_detection_hides_nothing():
    inv = _inv(services=None, dhcp_ranges=[_range("198.51.100.1", "198.51.100.9")])
    assert _run(inv)["dhcp.range_outside_interface_net"].passed is False


# ── no personal data in a finding ────────────────────────────────────────────────────────────────────────────────

def _isc_inv(show: bool) -> DhcpInventory:
    maps = [_smap("192.0.2.150", MAC_A, "laptop-zz"), _smap("192.0.2.150", MAC_B, "tablet-zz"), _smap("192.0.2.151", MAC_A, "phone-zz"), _smap("", MAC_C, "nameonly-zz")]
    return _inv(services=_services_of(dnsmasq=False, isc=True), isc=IscConfig(interfaces=[_isc_if("lan", maps=maps)]), isc_status="ok", show_isc_assignments=show)


def test_the_findings_never_carry_a_mac_address_or_a_name():
    for show in (True, False):
        dump = " ".join(f.model_dump_json() for f in evaluate(_isc_inv(show), [_lease("192.0.2.150", MAC_C)], now=NOW)).lower()
        for marker in (MAC_A, MAC_B, MAC_C, "laptop-zz", "tablet-zz", "phone-zz", "nameonly-zz"):
            assert marker.lower() not in dump


def test_the_isc_assignments_are_named_by_address_only_for_a_caller_with_hosts_leases():
    shown = _run(_isc_inv(True))["dhcp.duplicate_ip"].params["items"][0]
    assert shown["a"]["address"] == "192.0.2.150" and shown["a"]["interface"] == "lan"
    hidden = _run(_isc_inv(False))
    assert _failed(hidden) >= {"dhcp.duplicate_ip", "dhcp.duplicate_mac_same_net"}      # the problem is still reported ...
    for f in hidden.values():
        assert "192.0.2.150" not in f.model_dump_json() and "192.0.2.151" not in f.model_dump_json()      # ... without naming the address
    assert hidden["dhcp.duplicate_ip"].params["items"][0]["a"] == {"service": "isc", "kind": "isc_staticmap", "interface": "lan"}


def test_the_default_of_the_inventory_is_to_hide_the_isc_assignments():
    assert DhcpInventory().show_isc_assignments is False


def test_evaluate_changes_nothing_and_reads_nothing():
    inv = _isc_inv(True)
    before = inv.model_dump_json()
    evaluate(inv, [_lease("192.0.2.150")], now=NOW)
    assert inv.model_dump_json() == before


def test_the_kea_subnet_row_says_whether_it_collects_options_or_that_it_does_not_say():
    row = {"uuid": "s1", "subnet": "192.0.2.0/24", "pools": "", "option_data.routers": "", "option_data.domain_name_servers": "", "description": ""}
    assert network_service._kea_subnet(row).option_data_autocollect is None
    assert network_service._kea_subnet({**row, "option_data_autocollect": "1"}).option_data_autocollect is True
    assert network_service._kea_subnet({**row, "option_data_autocollect": "0"}).option_data_autocollect is False


def test_needs_leases_only_for_a_reservation_that_can_conflict():
    assert dhcp_checks.needs_leases(_inv()) is False
    assert dhcp_checks.needs_leases(_inv(dhcp_hosts=[_host_row("192.0.2.5", "")])) is False         # no MAC address
    assert dhcp_checks.needs_leases(_inv(dhcp_hosts=[_host_row("", MAC_A)])) is False                 # no address
    assert dhcp_checks.needs_leases(_inv(dhcp_hosts=[_host_row("192.0.2.5", MAC_A)])) is True
    assert dhcp_checks.needs_leases(_inv(services=_services_of(dnsmasq=False), dhcp_hosts=[_host_row("192.0.2.5", MAC_A)])) is False   # switched off: not checked


# ── route ────────────────────────────────────────────────────────────────────────────────────────────────────────

BASE = "https://fw-checks.test"
CHECKS = "/dhcp/checks"
DNSMASQ_LEASES = "/dnsmasq/leases/search"
BACKUP = "/core/backup/download/this"
ISC_MAC, ISC_NAME = "00:00:5e:00:53:63", "host-d"
MARK_MAC, MARK_NAME = "00:00:5e:00:53:09", "laptop-vorname-zz"


@pytest.fixture(autouse=True)
def _clean_state(respx_mock):
    from app.services import dhcp_option_checks, isc_source
    dhcp_service._cache.clear()
    dhcp_leases._last_read.clear()
    isc_source._isc_shared.clear()
    dhcp_option_checks._cache.clear()
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    yield
    dhcp_service._cache.clear()
    dhcp_leases._last_read.clear()
    isc_source._isc_shared.clear()
    dhcp_option_checks._cache.clear()


def _interfaces() -> dict:
    return {"rows": [{"device": "vtnet1_vlan10", "identifier": "lan", "description": "LAN", "status": "up", "is_physical": False, "ipv4": [{"ipaddr": "192.0.2.4/24"}]},
                     {"device": "vtnet0", "identifier": "wan", "description": "WAN", "status": "up", "is_physical": True, "ipv4": [{"ipaddr": "203.0.113.60/24"}]}]}


def _inventory(**over) -> dict:
    """Answers of the inventory reads (HostNetwork): one LAN, a dnsmasq range outside it, one reservation inside the other range."""
    base = {
        "/interfaces/overview/interfacesInfo": _interfaces(), "/interfaces/assignment/searchItem": {"rows": []}, "/interfaces/vlan_settings/searchItem": {"rows": []},
        "/interfaces/vip_settings/searchItem": {"rows": []}, "/routing/settings/searchGateway": {"rows": []}, "/routes/routes/searchroute": {"rows": []},
        "/unbound/settings/search_host_override/": {"rows": []},
        "/dnsmasq/settings/searchHost": {"rows": [{"uuid": "h1", "host": "printer", "domain": "", "ip": "192.0.2.120", "hwaddr": MARK_MAC, "lease_time": "", "descr": ""}]},
        "/kea/dhcpv4/searchSubnet": {"rows": []}, "/kea/dhcpv4/searchReservation": {"rows": []},
        "/dnsmasq/settings/search_range": load("dnsmasq_search_range"),
        "/unbound/settings/search_forward": {"rows": []}, "/unbound/settings/search_dot": {"rows": []},
    }
    base.update(over)
    return base


def _serve_all(respx_mock, answers: dict, inventory: dict | None = None, base: str = BASE) -> dict:
    routes = {}
    for path, reply in (inventory or _inventory()).items():
        respx_mock.get(f"{base}/api{path}").mock(return_value=reply if isinstance(reply, httpx.Response) else httpx.Response(200, json=reply))
    for path, reply in answers.items():
        routes[path] = respx_mock.get(f"{base}/api{path}")
        routes[path].mock(return_value=reply)
    return routes


def _answers(**over) -> dict:
    answers = {DNSMASQ: _dnsmasq(), KEA: _kea("0"), ISC: MISSING, SERVICES: _services(),
               DNSMASQ_LEASES: httpx.Response(200, json={"rows": [{"address": "192.0.2.120", "hwaddr": MAC_C, "hostname": MARK_NAME, "expire": 4102444800,
                                                                   "lease_type": "dynamic", "if_descr": "LAN"}], "interfaces": {}})}
    answers.update(over)
    return answers


async def _setup(client, respx_mock, answers=None, inventory=None, name="fw-checks"):
    host_id = await _host(client, name, BASE)
    return host_id, _serve_all(respx_mock, answers or _answers(), inventory)


async def _get(client, host_id, **kw):
    dhcp_leases._last_read.clear()
    return await client.get(f"/api/hosts/{host_id}/dhcp/checks", **kw)


def _found(response) -> dict:
    assert response.status_code == 200, response.text
    return {f["id"]: f for f in response.json()["findings"]}


@pytest.mark.asyncio
async def test_the_route_returns_every_check_of_the_catalogue(client, respx_mock):
    host_id, _ = await _setup(client, respx_mock)
    response = await _get(client, host_id)
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert [f["id"] for f in body["findings"]] == list(IDS) and body["backend"] == "dnsmasq" and body["isc_status"] == "none"
    found = _found(response)
    assert found["dhcp.range_outside_interface_net"]["passed"] is False         # the fixture's IPv4 range lies outside the LAN
    assert found["dhcp.reservation_lease_conflict"]["passed"] is False           # the account is the admin: it holds hosts.leases


@pytest.mark.asyncio
async def test_unknown_host_is_404_and_an_unreachable_firewall_is_a_502_without_its_text(client, respx_mock):
    assert (await client.get(f"/api/hosts/{uuid.uuid4()}/dhcp/checks")).status_code == 404
    host_id = await _host(client, "fw-checks-down", BASE)
    respx_mock.get(f"{BASE}/api/interfaces/overview/interfacesInfo").mock(return_value=httpx.Response(500, text="SECRET-UPSTREAM-TEXT"))
    r = await _get(client, host_id)
    assert r.status_code == 502 and "SECRET-UPSTREAM-TEXT" not in r.text


@pytest.mark.asyncio
async def test_a_caller_with_only_hosts_read_gets_the_checks_but_no_lease_is_read(client, respx_mock):
    # test_lease_conflict_is_undecided_without_hosts_leases
    host_id, routes = await _setup(client, respx_mock)
    assert (await client.post("/api/roles", json={"name": "Viewer", "permissions": ["hosts.read"]})).status_code == 201
    viewer = await _account(client, "vera-checks", "viewer")
    try:
        r = await _get(viewer, host_id)
        found = _found(r)
        assert found["dhcp.reservation_lease_conflict"]["passed"] is None and found["dhcp.reservation_lease_conflict"]["params"] == {"reason": "needs_hosts_leases"}
        assert found["dhcp.range_outside_interface_net"]["passed"] is False
        assert routes[DNSMASQ_LEASES].call_count == 0               # the lease endpoint was never asked
        assert MARK_NAME not in r.text and MAC_C not in r.text
    finally:
        await viewer.aclose()


@pytest.mark.asyncio
async def test_a_read_token_gets_the_checks_without_leases(client, respx_mock):
    host_id, routes = await _setup(client, respx_mock)
    token = await _make(client, scope="read", name="t-checks-read")
    async with _bearer(token["token"]) as api:
        found = _found(await _get(api, host_id))
    assert found["dhcp.reservation_lease_conflict"]["params"]["reason"] == "needs_hosts_leases" and routes[DNSMASQ_LEASES].call_count == 0


@pytest.mark.asyncio
async def test_a_caller_with_hosts_leases_gets_the_conflict_and_the_leases_are_read_once(client, respx_mock):
    host_id, routes = await _setup(client, respx_mock)
    reader = await _account(client, "rita-checks", "read_only")
    try:
        r = await _get(reader, host_id)
        found = _found(r)
        assert found["dhcp.reservation_lease_conflict"]["passed"] is False and found["dhcp.reservation_lease_conflict"]["params"]["items"][0]["address"] == "192.0.2.120"
        assert routes[DNSMASQ_LEASES].call_count == 1
        assert MARK_NAME not in r.text and MAC_C not in r.text and MARK_MAC not in r.text      # the finding names the object, not the devices
    finally:
        await reader.aclose()


@pytest.mark.asyncio
async def test_the_leases_are_read_at_most_every_10_seconds_and_the_check_says_so(client, respx_mock):
    host_id, routes = await _setup(client, respx_mock)
    assert _found(await _get(client, host_id))["dhcp.reservation_lease_conflict"]["passed"] is False
    again = _found(await client.get(f"/api/hosts/{host_id}/dhcp/checks"))["dhcp.reservation_lease_conflict"]
    assert again["passed"] is None and again["params"] == {"reason": "throttled"} and routes[DNSMASQ_LEASES].call_count == 1


@pytest.mark.asyncio
async def test_no_lease_is_read_when_no_reservation_could_conflict(client, respx_mock):
    host_id, routes = await _setup(client, respx_mock, inventory=_inventory(**{"/dnsmasq/settings/searchHost": {"rows": []}}))
    found = _found(await _get(client, host_id))
    assert found["dhcp.reservation_lease_conflict"]["passed"] is True and routes[DNSMASQ_LEASES].call_count == 0


@pytest.mark.asyncio
async def test_a_service_that_cannot_list_its_leases_leaves_the_conflict_undecided(client, respx_mock):
    host_id, _ = await _setup(client, respx_mock, _answers(**{DNSMASQ_LEASES: httpx.Response(500, json={})}))
    f = _found(await _get(client, host_id))["dhcp.reservation_lease_conflict"]
    assert f["passed"] is None and f["params"] == {"reason": "leases_unavailable"}


@pytest.mark.asyncio
async def test_a_section_that_cannot_be_read_is_listed_and_its_checks_are_undecided(client, respx_mock):
    inventory = _inventory(**{"/dnsmasq/settings/searchHost": httpx.Response(403, json={"errorMessage": "Forbidden"})})
    host_id, _ = await _setup(client, respx_mock, inventory=inventory)
    r = await _get(client, host_id)
    assert r.json()["unavailable"] == ["dhcp_hosts"]
    f = _found(r)["dhcp.duplicate_ip"]
    assert f["passed"] is None and f["params"] == {"reason": "section_unavailable", "sections": ["dhcp_hosts"]}


def _isc_answers(**over) -> dict:
    return _answers(**{ISC: _isc(), SERVICES: _services(dhcpd=True), DNSMASQ: _dnsmasq(enable="0"), BACKUP: httpx.Response(200, content=load_text("config_isc_dhcp.xml").encode())} | over)


@pytest.mark.asyncio
async def test_the_isc_section_is_checked_from_the_config_and_named_by_interface_for_a_caller_without_hosts_leases(client, respx_mock):
    # the config of the fixture has a range 192.0.2.100-199 and one assignment (192.0.2.50) on lan; add a second assignment on the same address
    xml = load_text("config_isc_dhcp.xml").replace("</staticmap>\n    </lan>", "</staticmap>\n      <staticmap><mac>00:00:5e:00:53:64</mac><ipaddr>192.0.2.50</ipaddr><hostname>host-e</hostname></staticmap>\n    </lan>")
    assert "host-e" in xml
    host_id, routes = await _setup(client, respx_mock, _isc_answers(**{BACKUP: httpx.Response(200, content=xml.encode())}))
    assert (await client.post("/api/roles", json={"name": "Viewer", "permissions": ["hosts.read"]})).status_code == 201
    viewer = await _account(client, "vera-isc-checks", "viewer")
    try:
        r = await _get(viewer, host_id)
        found = _found(r)
        assert r.json()["isc_status"] == "ok" and found["dhcp.duplicate_ip"]["passed"] is False
        assert found["dhcp.duplicate_ip"]["params"]["items"][0]["a"] == {"service": "isc", "kind": "isc_staticmap", "interface": "lan"}
        for marker in (ISC_MAC, ISC_NAME, "host-e", "192.0.2.50", "Printer"):
            assert marker not in r.text
        assert routes[BACKUP].call_count == 1
    finally:
        await viewer.aclose()
    admin = _found(await _get(client, host_id))
    assert admin["dhcp.duplicate_ip"]["params"]["items"][0]["a"]["address"] == "192.0.2.50"
    assert ISC_MAC not in str(admin) and ISC_NAME not in str(admin)


@pytest.mark.asyncio
async def test_a_download_that_failed_is_not_repeated_within_15_seconds_and_the_isc_checks_say_so(client, respx_mock):
    host_id, routes = await _setup(client, respx_mock, _isc_answers(**{BACKUP: httpx.Response(403, json={"errorMessage": "Forbidden"})}))
    assert (await _get(client, host_id)).json()["isc_status"] == "unavailable"
    again = await client.get(f"/api/hosts/{host_id}/dhcp/checks")
    assert again.json()["isc_status"] == "throttled" and again.json()["unavailable"] == ["isc"] and routes[BACKUP].call_count == 1
    assert _found(again)["dhcp.duplicate_ip"]["passed"] is None


@pytest.mark.asyncio
async def test_the_overview_and_the_checks_share_one_download_and_neither_starves(client, respx_mock):
    """Q7-14/S-6 part 1: one page load used to download the config.xml twice (two throttle keys). Now the second answer is the copy of the first."""
    host_id, routes = await _setup(client, respx_mock, _isc_answers())
    assert (await client.get(f"/api/hosts/{host_id}/dhcp")).json()["isc_status"] == "ok"
    checks = await client.get(f"/api/hosts/{host_id}/dhcp/checks")
    assert checks.json()["isc_status"] == "ok" and _found(checks)["dhcp.duplicate_ip"]["passed"] is not None
    assert routes[BACKUP].call_count == 1
    viewer = await _account(client, "carl-checks", "read_only")                 # another account within the 15 seconds: the copy, no second download
    try:
        assert (await viewer.get(f"/api/hosts/{host_id}/dhcp")).json()["isc_status"] == "ok"
    finally:
        await viewer.aclose()
    assert routes[BACKUP].call_count == 1


@pytest.mark.asyncio
async def test_an_unreadable_config_is_unavailable_not_an_error(client, respx_mock):
    host_id, _ = await _setup(client, respx_mock, _isc_answers(**{BACKUP: httpx.Response(200, content=b"<html/>")}))
    r = await _get(client, host_id)
    assert r.status_code == 200 and r.json()["isc_status"] == "unavailable" and "isc" in r.json()["unavailable"]


@pytest.mark.asyncio
async def test_no_lease_or_assignment_data_in_db_audit_or_log(client, respx_mock, caplog):
    caplog.set_level(logging.DEBUG)
    host_id, _ = await _setup(client, respx_mock, _isc_answers(**{DNSMASQ: _dnsmasq()}))
    assert (await _get(client, host_id)).status_code == 200
    stored = await _everything_stored()
    for place in (stored, caplog.text):
        for marker in (MARK_NAME, MAC_C, ISC_MAC, ISC_NAME, "Printer"):
            assert marker not in place, marker


def test_there_is_no_new_write_route_for_the_catalogue():
    from tests.test_permissions_equivalence import registered
    assert [m for m, p in registered() if p.endswith("/dhcp/checks")] == ["GET"]


@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["²", "٣", "3 600", "9" * 5000])
async def test_a_lease_time_in_the_config_that_is_no_number_does_not_break_the_checks(client, respx_mock, value):
    xml = load_text("config_isc_dhcp.xml").replace("<defaultleasetime>7200</defaultleasetime>", f"<defaultleasetime>{value}</defaultleasetime>")
    assert value in xml
    host_id, _ = await _setup(client, respx_mock, _isc_answers(**{BACKUP: httpx.Response(200, content=xml.encode())}))
    r = await _get(client, host_id)
    assert r.status_code == 200 and r.json()["isc_status"] == "ok"
