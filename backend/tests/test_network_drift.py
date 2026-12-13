"""Network configuration differences between the nodes of an HA cluster."""
import httpx
import pytest

from app.database import SessionLocal
from app.schemas.network import HostNetwork
from app.services import network_drift_service, notification_checks
from tests.opnsense_fixtures import load
from tests.test_network import DHCP_HOSTS, DNS_HOSTS, GATEWAYS, INTERFACES_INFO, KEA_RESERVATIONS, KEA_SUBNETS, ROUTES, VIPS, VLANS, ASSIGNMENTS

ENDPOINTS = {
    "/interfaces/overview/interfacesInfo": INTERFACES_INFO, "/interfaces/assignment/searchItem": ASSIGNMENTS,
    "/interfaces/vlan_settings/searchItem": VLANS, "/interfaces/vip_settings/searchItem": VIPS,
    "/routing/settings/searchGateway": GATEWAYS, "/routes/routes/searchroute": ROUTES,
    "/unbound/settings/search_host_override/": DNS_HOSTS, "/dnsmasq/settings/searchHost": DHCP_HOSTS,
    "/kea/dhcpv4/searchSubnet": KEA_SUBNETS, "/kea/dhcpv4/searchReservation": KEA_RESERVATIONS,
    "/dnsmasq/settings/search_range": load("dnsmasq_search_range"),
    "/unbound/settings/search_forward": load("unbound_search_forward"), "/unbound/settings/search_dot": load("unbound_search_dot"),
}


async def _host(client, name, base, cluster="ha"):
    r = await client.post("/api/hosts", json={"name": name, "base_url": base, "api_key": "k", "api_secret": "s",
                                              "verify_tls": False, "cluster_name": cluster})
    assert r.status_code == 201, r.text


# What the DHCP service detection (WP-11) asks besides the inventory: dnsmasq on, Kea off, no ISC plugin.
DETECTION = {
    "/dnsmasq/settings/get": (200, load("dnsmasq_settings_get")), "/kea/dhcpv4/get": (200, load("kea_dhcpv4_get")),
    "/dhcpv4/leases/search_lease": (404, {"errorMessage": "Endpoint not found"}), "/core/service/search": (200, load("core_service_search")),
    # and what the HA sync rule asks (WP-10): no node syncs anything
    "/core/hasync/get": (200, {"hasync": {"synchronizetoip": "", "syncitems": {}}}),
}


def _serve(respx_mock, base, **replace):
    for path, body in ENDPOINTS.items():
        respx_mock.get(f"{base}/api{path}").mock(return_value=httpx.Response(200, json=replace.get(path, body)))
    for path, (status, body) in DETECTION.items():
        respx_mock.get(f"{base}/api{path}").mock(return_value=httpx.Response(status, json=body))


def _net(**replace) -> HostNetwork:
    data = {
        "host_id": "x", "host_name": "x", "interfaces": [], "vlans": [], "vips": [], "gateways": [], "routes": [],
        "management_device": None, "can_configure_interfaces": True, "unavailable": [],
    }
    data.update(replace)
    return HostNetwork(**data)


def test_identical_configuration_has_no_differences_even_with_per_node_values():
    vip_a = {"uuid": "1", "interface": "lan", "interface_label": "LAN", "mode": "carp", "address": "192.168.1.1/24",
             "vhid": "10", "advbase": "1", "advskew": "0", "description": "x"}
    vip_b = {**vip_a, "uuid": "2", "advskew": "100"}   # advskew legitimately differs between master and backup
    a, b = _net(vips=[vip_a]), _net(vips=[vip_b])
    assert network_drift_service.compare({"a": a, "b": b}) == []


def test_missing_and_different_objects_are_reported_with_who_has_what():
    vlan = {"uuid": "1", "parent": "vtnet1", "tag": "10", "pcp": "0", "description": "LAN", "device": "vtnet1_vlan10"}
    gw_a = {"uuid": "g", "name": "WAN_GW", "description": "", "interface": "wan", "interface_label": "WAN", "ip_protocol": "inet",
            "address": "10.0.0.1", "is_default": True, "disabled": False, "priority": "255", "status": "Online"}
    a = _net(vlans=[vlan, {**vlan, "uuid": "2", "tag": "20"}], gateways=[gw_a])
    b = _net(vlans=[vlan], gateways=[{**gw_a, "address": "10.0.0.9"}])
    rows = {(r["category"], r["key"]): r for r in network_drift_service.compare({"a": a, "b": b})}
    assert rows[("vlans", "20@vtnet1")]["status"] == "missing" and rows[("vlans", "20@vtnet1")]["missing_from"] == ["b"]
    assert rows[("gateways", "WAN_GW")]["status"] == "different"
    assert rows[("gateways", "WAN_GW")]["signatures"]["a"] != rows[("gateways", "WAN_GW")]["signatures"]["b"]
    assert ("vlans", "10@vtnet1") not in rows


def test_a_category_one_node_cannot_deliver_is_not_reported_as_a_difference():
    vlan = {"uuid": "1", "parent": "vtnet1", "tag": "10", "pcp": "0", "description": "", "device": "d"}
    a, b = _net(vlans=[vlan]), _net(vlans=[], unavailable=["vlans"])
    assert network_drift_service.compare({"a": a, "b": b}) == []


@pytest.mark.asyncio
async def test_endpoint_and_alert_report_a_route_missing_on_one_node(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    await _host(client, "fw-da", "https://10.20.30.91")
    await _host(client, "fw-db", "https://10.20.30.92")
    _serve(respx_mock, "https://10.20.30.91")
    _serve(respx_mock, "https://10.20.30.92", **{"/routes/routes/searchroute": {"rows": []}})
    body = (await client.get("/api/network/drift")).json()
    cluster = next(c for c in body["clusters"] if c["name"] == "ha")
    assert cluster["unreachable"] == []
    diff = [d for d in cluster["differences"] if d["category"] == "routes"]
    assert [(d["key"], d["status"], d["missing_from"]) for d in diff] == [("10.9.0.0/16", "missing", ["fw-db"])]

    async with SessionLocal() as db:
        problems = await notification_checks.check_network_drift(db)
    mine = [v for k, v in problems.items() if k.startswith("ha:routes:")]
    assert mine and mine[0]["missing_from"] == ["fw-db"] and "Route" in mine[0]["object"]


@pytest.mark.asyncio
async def test_an_unreachable_node_keeps_open_alerts_instead_of_resolving_them(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    await _host(client, "fw-dc", "https://10.20.30.93", cluster="ha2")
    await _host(client, "fw-dd", "https://10.20.30.94", cluster="ha2")
    _serve(respx_mock, "https://10.20.30.93")
    respx_mock.get(url__regex=r"https://10\.20\.30\.94/.*").mock(side_effect=httpx.ConnectError("down"))
    async with SessionLocal() as db:
        problems = await notification_checks.check_network_drift(db)
    assert "ha2:" in problems.preserve_prefixes


def _range(**over) -> dict:
    row = {"uuid": "r1", "interface": "lan", "start_addr": "198.51.100.41", "end_addr": "198.51.100.245", "subnet_mask": "",
           "lease_time": "", "domain": "", "nosync": False, "description": ""}
    row.update(over)
    return row


def test_a_dhcp_range_missing_on_a_node_is_reported():
    a, b = _net(dhcp_ranges=[_range(), _range(uuid="r2", start_addr="198.51.100.100", end_addr="198.51.100.120")]), _net(dhcp_ranges=[_range()])
    rows = network_drift_service.compare({"a": a, "b": b})
    assert [(r["category"], r["key"], r["status"], r["missing_from"]) for r in rows] == [
        ("dhcp_ranges", "lan|198.51.100.100|198.51.100.120", "missing", ["b"])]


def test_a_dhcp_range_with_a_different_lease_time_or_domain_differs():
    a, b = _net(dhcp_ranges=[_range(lease_time="86400")]), _net(dhcp_ranges=[_range(lease_time="600")])
    [row] = network_drift_service.compare({"a": a, "b": b})
    assert row["status"] == "different" and row["signatures"] == {"a": "86400|", "b": "600|"}
    c, d = _net(dhcp_ranges=[_range(domain="lan.example.test")]), _net(dhcp_ranges=[_range()])
    assert [r["status"] for r in network_drift_service.compare({"c": c, "d": d})] == ["different"]


def test_the_same_addresses_on_another_interface_are_another_range():
    a, b = _net(dhcp_ranges=[_range(interface="lan")]), _net(dhcp_ranges=[_range(interface="opt1")])
    rows = network_drift_service.compare({"a": a, "b": b})
    assert sorted((r["key"], r["status"]) for r in rows) == [("lan|198.51.100.41|198.51.100.245", "missing"), ("opt1|198.51.100.41|198.51.100.245", "missing")]
    c, d = _net(dhcp_ranges=[_range(end_addr="198.51.100.245")]), _net(dhcp_ranges=[_range(end_addr="198.51.100.200")])
    assert len(network_drift_service.compare({"c": c, "d": d})) == 2


def test_a_nosync_range_is_never_compared():
    # node-specific on purpose (the HA sync leaves it alone): neither "missing" nor "different", whichever node has it
    a, b = _net(dhcp_ranges=[_range(nosync=True)]), _net(dhcp_ranges=[])
    assert network_drift_service.compare({"a": a, "b": b}) == []
    c, d = _net(dhcp_ranges=[_range(nosync=True, lease_time="60")]), _net(dhcp_ranges=[_range(nosync=True, lease_time="900")])
    assert network_drift_service.compare({"c": c, "d": d}) == []
    # the same range synchronised on one node and marked nosync on the other is no pair: only the synchronised one counts
    e, f = _net(dhcp_ranges=[_range()]), _net(dhcp_ranges=[_range(nosync=True)])
    assert [r["status"] for r in network_drift_service.compare({"e": e, "f": f})] == ["missing"]


def test_ranges_are_skipped_when_a_node_cannot_read_them():
    a, b = _net(dhcp_ranges=[_range()]), _net(dhcp_ranges=[], unavailable=["dhcp_ranges"])
    assert network_drift_service.compare({"a": a, "b": b}) == []


def test_a_node_without_a_range_list_does_not_hide_other_categories():
    vlan = {"uuid": "1", "parent": "vtnet1", "tag": "10", "pcp": "0", "description": "", "device": "d"}
    a, b = _net(vlans=[vlan], dhcp_ranges=[_range()]), _net(vlans=[], unavailable=["dhcp_ranges"])
    assert [r["category"] for r in network_drift_service.compare({"a": a, "b": b})] == ["vlans"]


@pytest.mark.asyncio
async def test_network_drift_alarm_names_the_dhcp_range(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    await _host(client, "fw-ea", "https://10.20.30.95", cluster="ha3")
    await _host(client, "fw-eb", "https://10.20.30.96", cluster="ha3")
    _serve(respx_mock, "https://10.20.30.95")
    _serve(respx_mock, "https://10.20.30.96", **{"/dnsmasq/settings/search_range": {"rows": []}})
    body = (await client.get("/api/network/drift")).json()
    cluster = next(c for c in body["clusters"] if c["name"] == "ha3")
    assert sorted(d["key"] for d in cluster["differences"] if d["category"] == "dhcp_ranges") == ["lan|198.51.100.41|198.51.100.245", "lan|::1000|::2000"]

    async with SessionLocal() as db:
        problems = await notification_checks.check_network_drift(db)
    mine = {k: v for k, v in problems.items() if k.startswith("ha3:dhcp_ranges:")}
    assert set(mine) == {"ha3:dhcp_ranges:lan|198.51.100.41|198.51.100.245", "ha3:dhcp_ranges:lan|::1000|::2000"}
    problem = mine["ha3:dhcp_ranges:lan|198.51.100.41|198.51.100.245"]
    assert problem["object"] == "DHCP-Bereich lan|198.51.100.41|198.51.100.245" and problem["missing_from"] == ["fw-eb"]
    assert problem["status"] == "fehlt auf einem Knoten"


@pytest.mark.asyncio
async def test_an_unreadable_range_list_is_no_alarm_and_a_nosync_range_is_no_alarm(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    await _host(client, "fw-fa", "https://10.20.30.97", cluster="ha4")
    await _host(client, "fw-fb", "https://10.20.30.98", cluster="ha4")
    nosync = load("dnsmasq_search_range")
    for row in nosync["rows"]:
        row["nosync"] = "1"
    _serve(respx_mock, "https://10.20.30.97", **{"/dnsmasq/settings/search_range": nosync})
    _serve(respx_mock, "https://10.20.30.98", **{"/dnsmasq/settings/search_range": {"rows": []}})
    async with SessionLocal() as db:
        assert not [k for k in await notification_checks.check_network_drift(db) if k.startswith("ha4:")]
