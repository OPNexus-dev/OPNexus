"""Hints about conflicting addresses and names (1.44 Phase 2, P2-11): the four rules, what they must NOT say, and who sees what.

Pure tests over hand-made caches (documentation addresses, MAC addresses 00:00:5e:00:53:xx); one route test through the real cache."""
import uuid

import httpx
import pytest

from app.schemas.dhcp import (
    DhcpCacheHost, DhcpCacheInterface, DhcpCacheIscInterface, DhcpCacheKeaReservation, DhcpCacheKeaSubnet, DhcpCacheRange, DhcpCacheVip, DhcpServices,
    DhcpServiceState, HostDhcpCopy, HostDhcpData, IscStaticMap,
)
from app.schemas.dns import DnsOverride, HostDns
from app.services import address_conflicts as ac, dhcp_inventory, dhcp_leases, dhcp_service, isc_source
from tests.dhcp_world import firewall, read_dns

MAC1, MAC2, MAC3 = "00:00:5e:00:53:01", "00:00:5e:00:53:02", "00:00:5e:00:53:03"


def _services(backend="kea"):
    state = DhcpServiceState(installed=True, enabled=True, running=True)
    off = DhcpServiceState(installed=True, enabled=False, running=False)
    return DhcpServices(backend=backend, dnsmasq=state if backend == "dnsmasq" else off, kea=state if backend == "kea" else off, isc=off)


def _fw(name, cluster="c1", *, reservations=(), pools="", backend="kea", ha=None, hosts=(), isc=(), interfaces=(), vips=(), ranges=()):
    data = HostDhcpData(
        services=_services(backend), kea_ha=ha,
        kea_subnets=[DhcpCacheKeaSubnet(uuid="s", subnet="192.0.2.0/24", pools=pools, description="")] if pools else [],
        kea_reservations=[DhcpCacheKeaReservation(uuid=f"k{n}", subnet="192.0.2.0/24", ip_address=ip, hw_address=mac, hostname=host, description="")
                          for n, (ip, mac, host) in enumerate(reservations)],
        dnsmasq_hosts=[DhcpCacheHost(uuid=f"h{n}", host=host, domain="", ip=ip, hwaddr=mac, description="") for n, (ip, mac, host) in enumerate(hosts)],
        dnsmasq_ranges=[DhcpCacheRange(uuid="r", interface="lan", start_addr=a, end_addr=b, subnet_mask="", nosync=False, description="") for a, b in ranges],
        interfaces=[DhcpCacheInterface(identifier="lan", device="x", description="LAN", enabled=True, addresses=list(interfaces))],
        vips=[DhcpCacheVip(uuid="v", interface="lan", mode="carp", address=a, vhid="1") for a in vips],
        isc=[DhcpCacheIscInterface(if_="lan", enabled=True, range_from="", range_to="",
                                   staticmaps=[IscStaticMap(mac=mac, ipaddr=ip, hostname=host, description="", own_dns=False) for ip, mac, host in isc])] if isc else [])
    return HostDhcpCopy(host_id=str(uuid.uuid5(uuid.NAMESPACE_DNS, name)), host_name=name, cluster_name=cluster, fetched_at="2026-12-10T10:00:00+00:00", data=data)


def _ids(found):
    return [c.id for c in found]


# ── same IP, two MAC addresses ──────────────────────────────────────────────────────────────────────────────────

def test_two_macs_same_ip_in_cluster_is_one_finding():
    a = _fw("fw-a", reservations=[("192.0.2.20", MAC1, "x")])
    b = _fw("fw-b", reservations=[("192.0.2.20", MAC2, "x")])
    found = ac.same_ip_two_macs([a, b], True)
    assert _ids(found) == ["addr.same_ip_two_macs_in_cluster"] and found[0].params == {"cluster": "c1", "address": "192.0.2.20", "hosts": ["fw-a", "fw-b"], "macs": 2}
    both = _fw("fw-b", reservations=[("192.0.2.20", MAC2, "x"), ("192.0.2.20", MAC1, "x")])
    assert len(ac.same_ip_two_macs([_fw("fw-a", reservations=[("192.0.2.20", MAC1, "x"), ("192.0.2.20", MAC2, "x")]), both], True)) == 1    # synced: still one
    assert "00:00:5e" not in str([c.model_dump() for c in found])                  # a finding never carries a MAC address


def test_the_same_reservation_on_both_nodes_is_no_finding():
    a = _fw("fw-a", reservations=[("192.0.2.20", MAC1.upper(), "x")])
    b = _fw("fw-b", reservations=[("192.0.2.20", MAC1, "x")])
    assert ac.same_ip_two_macs([a, b], True) == []                                  # the same MAC in another notation is the same device


def test_same_private_net_two_sites_is_no_finding():
    site1 = _fw("fw-s1", cluster="site1", reservations=[("192.0.2.20", MAC1, "x"), ("192.0.2.77", MAC3, "z")], pools="192.0.2.100-192.0.2.150", interfaces=["192.0.2.1/24"])
    site2 = _fw("fw-s2", cluster="site2", reservations=[("192.0.2.20", MAC2, "x")], pools="192.0.2.100-192.0.2.150", interfaces=["192.0.2.77/24"])
    assert ac.same_ip_two_macs([site1, site2], True) == [] and ac.two_servers([site1, site2]) == []
    site3 = _fw("fw-s3", cluster="site3", reservations=[("192.0.2.99", MAC3, "z")], interfaces=["192.0.2.20/24"])
    assert ac.reservation_is_firewall([site1, site3], {site3.host_id: "192.0.2.20"}, True) == []        # another site's firewall address is not compared
    no_cluster = [_fw("fw-x", cluster=None, reservations=[("192.0.2.20", MAC1, "x")]), _fw("fw-y", cluster=None, reservations=[("192.0.2.20", MAC2, "x")])]
    assert ac.same_ip_two_macs(no_cluster, True) == []                              # not in a cluster: different firewalls, never compared
    alone = _fw("fw-z", cluster=None, reservations=[("192.0.2.20", MAC1, "x")], hosts=[("192.0.2.20", MAC2, "y")])
    twice = ac.same_ip_two_macs([alone, *no_cluster], True)                          # ... but a firewall without a cluster is compared with itself
    assert [(c.id, c.host_ids, c.params) for c in twice] == [("addr.same_ip_two_macs_on_firewall", [alone.host_id], {"address": "192.0.2.20", "host": "fw-z", "macs": 2})]
    same_device = _fw("fw-q", cluster=None, reservations=[("192.0.2.20", MAC1, "x")], hosts=[("192.0.2.20", MAC1.upper(), "y")])
    assert ac.same_ip_two_macs([same_device], True) == []                            # the same device twice is no conflict


def test_isc_assignments_take_part_only_for_a_caller_who_may_see_them():
    a = _fw("fw-a", reservations=[("192.0.2.20", MAC1, "x")])
    b = _fw("fw-b", backend="dnsmasq", isc=[("192.0.2.20", MAC3, "y")])
    assert _ids(ac.same_ip_two_macs([a, b], True)) == ["addr.same_ip_two_macs_in_cluster"]
    assert ac.same_ip_two_macs([a, b], False) == []


# ── two servers, same net ───────────────────────────────────────────────────────────────────────────────────────

def test_two_active_servers_with_overlapping_pools_in_a_cluster_are_one_finding():
    a = _fw("fw-a", pools="192.0.2.100-192.0.2.150", ha=False)
    b = _fw("fw-b", pools="192.0.2.140-192.0.2.199", ha=False)
    found = ac.two_servers([a, b])
    assert _ids(found) == ["addr.dhcp_two_servers_same_net"] and found[0].params["from"] == "192.0.2.140" and found[0].params["to"] == "192.0.2.150"
    assert found[0].params["hosts"] == ["fw-a", "fw-b"] and found[0].params["cluster"] == "c1"


def test_split_pools_and_kea_ha_are_no_finding():
    assert ac.two_servers([_fw("fw-a", pools="192.0.2.100-192.0.2.149", ha=False), _fw("fw-b", pools="192.0.2.150-192.0.2.199", ha=False)]) == []   # split scope
    assert ac.two_servers([_fw("fw-a", pools="192.0.2.100-192.0.2.150", ha=True), _fw("fw-b", pools="192.0.2.100-192.0.2.150", ha=True)]) == []       # Kea HA
    assert ac.two_servers([_fw("fw-a", pools="192.0.2.100-192.0.2.150", ha=None), _fw("fw-b", pools="192.0.2.100-192.0.2.150", ha=None)]) == []       # unknown: no claim
    assert ac.two_servers([_fw("fw-a", pools="192.0.2.100-192.0.2.150", ha=True), _fw("fw-b", pools="192.0.2.100-192.0.2.150", ha=False)]) != []       # one side without HA


def test_dnsmasq_on_both_nodes_has_no_ha_and_is_a_finding_a_server_that_is_off_is_not():
    a = _fw("fw-a", backend="dnsmasq", ranges=[("192.0.2.100", "192.0.2.150")])
    b = _fw("fw-b", backend="dnsmasq", ranges=[("192.0.2.120", "192.0.2.130")])
    assert _ids(ac.two_servers([a, b])) == ["addr.dhcp_two_servers_same_net"]
    b.data.services.dnsmasq.enabled = False
    b.data.services.backend = "none"
    assert ac.two_servers([a, b]) == []


def test_isc_is_not_judged_because_its_failover_is_not_read():
    a = _fw("fw-a", backend="isc", ranges=[("192.0.2.100", "192.0.2.150")])
    b = _fw("fw-b", backend="isc", ranges=[("192.0.2.100", "192.0.2.150")])
    assert ac.two_servers([a, b]) == []


# ── reservation on a firewall address ───────────────────────────────────────────────────────────────────────────

def test_a_reservation_on_an_address_of_the_firewall_or_its_cluster_mate_is_a_hint():
    a = _fw("fw-a", reservations=[("192.0.2.2", MAC1, "x"), ("192.0.2.9", MAC1, "y"), ("192.0.2.77", MAC1, "z")], interfaces=["192.0.2.1/24"], vips=["192.0.2.2/24"])
    b = _fw("fw-b", interfaces=["192.0.2.9/24"])
    found = ac.reservation_is_firewall([a, b], {a.host_id: "192.0.2.77"}, True)
    assert sorted(c.params["address"] for c in found) == ["192.0.2.2", "192.0.2.77", "192.0.2.9"]
    assert {c.params["firewall"] for c in found if c.params["address"] == "192.0.2.9"} == {"fw-b"}


# ── name collision ──────────────────────────────────────────────────────────────────────────────────────────────

def _dns(copy, *overrides):
    return {copy.host_id: HostDns(host_id=uuid.UUID(copy.host_id), host_name=copy.host_name, overrides=[DnsOverride(uuid=f"o{n}", **o) for n, o in enumerate(overrides)])}


def test_a_reservation_name_that_is_a_host_override_with_another_address_is_a_finding():
    a = _fw("fw-a", reservations=[("192.0.2.20", MAC1, "host-a")], hosts=[("192.0.2.21", MAC2, "host-b")])
    dns = _dns(a, dict(hostname="host-a", domain="example.test", server="192.0.2.99"), dict(hostname="host-b", domain="", server="192.0.2.21"))
    found = ac.name_collisions([a], dns, True)
    assert _ids(found) == ["dns.name_collision"] and found[0].params == {"host": "fw-a", "name": "host-a.example.test", "reservation_address": "192.0.2.20",
                                                                          "override_address": "192.0.2.99"}


def test_same_address_other_firewall_other_domain_and_a_disabled_override_are_no_collision():
    a = _fw("fw-a", reservations=[("192.0.2.20", MAC1, "host-a")], hosts=[("192.0.2.30", MAC2, "host-c")])
    dns = _dns(a, dict(hostname="host-a", server="192.0.2.20"), dict(hostname="host-c", server="192.0.2.31", enabled=False), dict(hostname="host-d", server="192.0.2.5"))
    assert ac.name_collisions([a], dns, True) == []
    other = _fw("fw-z")
    assert ac.name_collisions([a], _dns(other, dict(hostname="host-a", server="192.0.2.99")), True) == []             # an override of ANOTHER firewall
    domains = _fw("fw-a", hosts=[("192.0.2.30", MAC2, "host-a")])
    domains.data.dnsmasq_hosts[0].domain = "lan.test"
    assert ac.name_collisions([domains], _dns(domains, dict(hostname="host-a", domain="example.test", server="192.0.2.99")), True) == []   # another domain


def test_isc_names_take_part_in_a_collision_only_with_hosts_leases():
    a = _fw("fw-a", isc=[("192.0.2.20", MAC1, "host-a")])
    dns = _dns(a, dict(hostname="host-a", server="192.0.2.99"))
    assert _ids(ac.name_collisions([a], dns, True)) == ["dns.name_collision"] and ac.name_collisions([a], dns, False) == []


# ── the route, through the real caches ──────────────────────────────────────────────────────────────────────────

@pytest.fixture(autouse=True)
def _clean(respx_mock):
    from app.services import address_index
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    for reset in (dhcp_service._cache, dhcp_leases._last_read, isc_source._isc_shared, dhcp_inventory._attempts, address_index._built):
        reset.clear()
    yield
    for reset in (dhcp_service._cache, dhcp_leases._last_read, isc_source._isc_shared, dhcp_inventory._attempts, address_index._built):
        reset.clear()


@pytest.mark.asyncio
async def test_the_conflicts_route_reports_a_name_collision_from_the_caches_and_no_mac(client, respx_mock):
    from app.database import SessionLocal
    from app.models.host import OpnsenseHost
    host_id, _ = await firewall(client, respx_mock, "https://198.51.100.198", "fw-cf1", network={
        "/unbound/settings/search_host_override/": httpx.Response(200, json={"rows": [{"uuid": "d1", "enabled": "1", "hostname": "host-b", "domain": "example.test",
                                                                                         "rr": "A", "server": "192.0.2.199", "description": "", "isAlias": False}]})})
    async with SessionLocal() as db:
        await dhcp_inventory.refresh_host(db, await db.get(OpnsenseHost, uuid.UUID(host_id)), force=True)
    await read_dns(host_id)
    r = await client.get("/api/addresses/conflicts")
    assert r.status_code == 200
    body = r.json()
    assert [c["id"] for c in body["conflicts"]] == ["dns.name_collision"] and body["conflicts"][0]["params"]["override_address"] == "192.0.2.199"
    assert "00:00:5e" not in r.text and body["personal_data_included"] is True and body["sources"][0]["host_name"] == "fw-cf1"


@pytest.mark.asyncio
async def test_a_reader_without_hosts_leases_gets_the_conflicts_without_the_personal_part(client, respx_mock):
    await firewall(client, respx_mock, "https://198.51.100.199", "fw-cf2")
    assert (await client.post("/api/roles", json={"name": "Cfreader", "permissions": ["hosts.read"]})).status_code == 201
    from tests.test_dhcp_leases import _account
    reader = await _account(client, "user-cfreader", "cfreader")
    try:
        body = (await reader.get("/api/addresses/conflicts")).json()
    finally:
        await reader.aclose()
    assert body["personal_data_included"] is False and body["conflicts"] == []
