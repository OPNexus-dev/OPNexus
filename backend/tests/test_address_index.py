"""The address overview (1.44 Phase 2, P2-11): query, sources, free addresses, the routes and what they may show.

Privacy is the point of most tests: MAC addresses and ISC assignments only with `hosts.leases`; looking at them is audited without the query; leases
only live and never stored. Answers come from tests/dhcp_world.py (documentation addresses; the Kea and ISC rows are `derived`, UNCHECKED live)."""
import ipaddress
import logging
import os
import time
import uuid
from datetime import timedelta

import httpx
import pytest

from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.models.host import OpnsenseHost
from app.models.port_forward import PortForwardRule
from app.schemas.addresses import AddressHit
from app.schemas.dhcp import HostDhcpCopy
from app.services import address_index as ai, backup_store, dhcp_inventory, dhcp_leases, dhcp_service, isc_source
from tests.dhcp_world import firewall, isc_active, isc_config_xml, read_dns
from tests.test_dhcp_leases import MARK_MAC, MARK_NAME, _account, _dhcp_events, _everything_stored, _marked
from tests.test_dhcp_service import KEA, _kea


@pytest.fixture(autouse=True)
def _clean(respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    for reset in (dhcp_service._cache, dhcp_leases._last_read, isc_source._isc_shared, dhcp_inventory._attempts, ai._built, ai._dns_built):
        reset.clear()
    yield
    for reset in (dhcp_service._cache, dhcp_leases._last_read, isc_source._isc_shared, dhcp_inventory._attempts, ai._built, ai._dns_built):
        reset.clear()


async def _inventory_text() -> str:
    """The stored copies in full (the repr of a table row cuts long values, so `_everything_stored` does not show them)."""
    import json

    from sqlalchemy import select

    from app.models.network_inventory import NetworkInventory
    async with SessionLocal() as db:
        return "\n".join(json.dumps(row.data) for row in (await db.execute(select(NetworkInventory))).scalars())


async def _read(host_id):
    async with SessionLocal() as db:
        return await dhcp_inventory.refresh_host(db, await db.get(OpnsenseHost, uuid.UUID(host_id)), force=True)


def _snapshot(host_id, content: bytes, age=timedelta(hours=1)):
    name = backup_store.save_snapshot(uuid.UUID(host_id), content)
    stamp = time.time() - age.total_seconds()
    os.utime(backup_store._host_dir(uuid.UUID(host_id)) / name, (stamp, stamp))


async def _world(client, respx_mock, base="https://198.51.100.191", name="fw-adr1", **kw):
    """A firewall with all three services' configuration in the cache (Kea reservation, dnsmasq host, ISC assignment from a local backup)."""
    host_id, routes = await firewall(client, respx_mock, base, name, answers=isc_active(), **kw)
    _snapshot(host_id, isc_config_xml())
    await _read(host_id)
    await read_dns(host_id)
    return host_id, routes


def _hit(address, source="kea_reservation", mac=None, name="", host="h1", **kw):
    return AddressHit(address=address, mac=mac, name=name, host_id=host, host_name="fw", source=source, **kw)


# ── the query (pure) ──────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("q,kind", [("192.0.2.5", "ip"), ("2001:db8::1", "ip"), ("192.0.2.0/24", "net"), ("00:00:5e:00:53:01", "mac"), ("00:00:5e", "mac"),
                                    ("00005e005301", "mac"), ("2001:db8", "text"), ("host-a", "text"), ("192.0.2.", "text"), ("deadbeef", "text")])
def test_what_kind_of_query_it_is(q, kind):
    assert ai.parse_query(q).kind == kind


def test_search_finds_an_address_a_network_a_name_and_a_mac():
    entries = [_hit("192.0.2.5", name="host-a", mac="00:00:5e:00:53:01"), _hit("192.0.2.6", name="host-b"), _hit("198.51.100.7", name="host-c"),
               _hit("2001:db8::5", name="host-v6")]
    def found(q, **kw):
        return [h.address for h in ai.search(entries, q, may_leases=kw.get("may", True))[0]]
    assert found("192.0.2.5") == ["192.0.2.5"] and found("192.0.2.0/24") == ["192.0.2.5", "192.0.2.6"] and found("host-") == ["192.0.2.5", "192.0.2.6", "198.51.100.7", "2001:db8::5"]
    assert found("00:00:5e:00:53") == ["192.0.2.5"] and found("2001:db8::/32") == ["2001:db8::5"] and found("192.0.2.") == ["192.0.2.5", "192.0.2.6"]
    assert found("x") == [] and found(" ") == []                                   # shorter than two characters finds nothing


def test_the_result_is_sorted_by_address_numerically_and_cut_at_the_limit():
    entries = [_hit(f"192.0.2.{n}") for n in (100, 9, 20)]
    assert [h.address for h in ai.search(entries, "192.0.2.", may_leases=True)[0]] == ["192.0.2.9", "192.0.2.20", "192.0.2.100"]
    hits, truncated = ai.search(entries, "192.0.2.", may_leases=True, limit=2)
    assert len(hits) == 2 and truncated is True


def test_mac_hidden_without_hosts_leases():
    entries = [_hit("192.0.2.5", name="host-a", mac="00:00:5e:00:53:01")]
    shown = ai.search(entries, "192.0.2.5", may_leases=False)[0]
    assert shown[0].mac is None and entries[0].mac == "00:00:5e:00:53:01"            # a copy: the entries themselves are untouched
    assert ai.search(entries, "00:00:5e:00:53:01", may_leases=False) == ([], False)      # a MAC address finds nothing without the right ...
    assert [h.address for h in ai.search(entries, "00:00:5e:00:53:01", may_leases=True)[0]] == ["192.0.2.5"]         # ... and exactly this with it


def test_isc_maps_hidden_without_hosts_leases():
    entries = [_hit("192.0.2.50", source="isc_staticmap", mac="00:00:5e:00:53:63", name="host-d"), _hit("192.0.2.51", name="host-e")]
    assert [h.address for h in ai.search(entries, "192.0.2.0/24", may_leases=False)[0]] == ["192.0.2.51"]
    assert ai.search(entries, "host-d", may_leases=False) == ([], False)
    assert [h.address for h in ai.search(entries, "host-d", may_leases=True)[0]] == ["192.0.2.50"]


# ── entries from the cache (pure) ───────────────────────────────────────────────────────────────────────────────

def _copy():
    from app.schemas.dhcp import (DhcpCacheHost, DhcpCacheInterface, DhcpCacheIscInterface, DhcpCacheKeaReservation, DhcpCacheKeaSubnet, DhcpCacheRange,
                                  DhcpCacheVip, HostDhcpData, IscStaticMap)
    data = HostDhcpData(
        interfaces=[DhcpCacheInterface(identifier="lan", device="vtnet1", description="LAN", enabled=True, addresses=["192.0.2.1/24", "192.0.2.3/24"])],
        vips=[DhcpCacheVip(uuid="v1", interface="lan", mode="ipalias", address="192.0.2.3/24", description="alias")],
        dnsmasq_hosts=[DhcpCacheHost(uuid="d1", host="host-a", domain="example.test", ip="192.0.2.30,2001:db8::30", hwaddr="00:00:5e:00:53:01", description="")],
        dnsmasq_ranges=[DhcpCacheRange(uuid="r1", interface="lan", start_addr="192.0.2.100", end_addr="192.0.2.109", subnet_mask="", nosync=False, description="")],
        kea_subnets=[DhcpCacheKeaSubnet(uuid="s1", subnet="192.0.2.0/24", pools="192.0.2.110-192.0.2.119\n192.0.2.120 - 192.0.2.129", description="")],
        kea_reservations=[DhcpCacheKeaReservation(uuid="k1", subnet="192.0.2.0/24", ip_address="192.0.2.140", hw_address="00:00:5e:00:53:02", hostname="host-b",
                                                   description="")],
        isc=[DhcpCacheIscInterface(if_="lan", enabled=True, range_from="192.0.2.150", range_to="192.0.2.159",
                                   staticmaps=[IscStaticMap(mac="00:00:5e:00:53:63", ipaddr="192.0.2.50", hostname="host-d", description="", own_dns=False)])])
    return HostDhcpCopy(host_id="h1", host_name="fw", cluster_name="c1", fetched_at="2026-12-10T10:00:00+00:00", data=data)


def test_free_addresses_with_thousands_of_disjoint_pools_stay_correct_and_quick():
    import time as _time
    from app.schemas.dhcp import DhcpCacheRange
    copy = _copy()
    copy.data.dnsmasq_ranges = [DhcpCacheRange(uuid=f"r{n}", interface="lan", start_addr=f"10.0.{n // 128}.{(n % 128) * 2}", end_addr=f"10.0.{n // 128}.{(n % 128) * 2}",
                                               subnet_mask="", nosync=False, description="") for n in range(0, 512)]       # every second address of 10.0.0.0/23
    copy.data.kea_subnets, copy.data.isc, copy.data.kea_reservations, copy.data.interfaces, copy.data.vips, copy.data.dnsmasq_hosts = [], [], [], [], [], []
    network = ipaddress.ip_network("10.0.0.0/16")
    started = _time.monotonic()
    free = ai.free_addresses(copy, network, 50)
    assert _time.monotonic() - started < 1.0
    assert free[:3] == ["10.0.0.1", "10.0.0.3", "10.0.0.5"] and len(free) == 50 and "10.0.0.2" not in free
    naive = [str(ip) for ip in network.hosts() if int(ip) not in {a for a in range(int(network[0]), int(network[0]) + 1024, 2)}][:50]
    assert free == naive
    # the slow case: a /16 that is taken to its very end (1000 disjoint pools of 60 addresses, the gaps between them held by active leases), so every one of
    # the 65 534 addresses is checked against every pool range unless the pools are searched by bisection
    crowded = _copy()
    crowded.data.dnsmasq_ranges = [DhcpCacheRange(uuid=f"p{n}", interface="lan", start_addr=str(ipaddress.ip_address(int(network[0]) + n * 64)),
                                                  end_addr=str(ipaddress.ip_address(int(network[0]) + n * 64 + 59)), subnet_mask="", nosync=False, description="")
                                   for n in range(1000)]
    crowded.data.kea_subnets, crowded.data.isc, crowded.data.kea_reservations, crowded.data.interfaces, crowded.data.vips, crowded.data.dnsmasq_hosts = [], [], [], [], [], []
    gaps = [int(network[0]) + n * 64 + k for n in range(1000) for k in range(60, 64)]
    free_from = int(network[0]) + 64000
    started = _time.monotonic()
    result = ai.free_addresses(crowded, network, 5, extra_used=gaps)
    elapsed = _time.monotonic() - started
    assert result == [str(ipaddress.ip_address(free_from + k)) for k in range(5)] and elapsed < 0.5, elapsed


def _neighbour_copy():
    """The second firewall of a pair/site: its interface and management address sit in the same network as `_copy()` (192.0.2.0/24), `_copy()` does not know them."""
    from app.schemas.dhcp import DhcpCacheInterface, DhcpCacheRange, HostDhcpData
    data = HostDhcpData(interfaces=[DhcpCacheInterface(identifier="lan", device="vtnet1", description="LAN", enabled=True, addresses=["192.0.2.4/24"]),
                                    DhcpCacheInterface(identifier="opt1", device="vtnet2", description="DMZ", enabled=True, addresses=["198.51.100.1/24"]),
                                    DhcpCacheInterface(identifier="opt2", device="vtnet3", description="off", enabled=False, addresses=["203.0.113.1/24"])],
                        dnsmasq_ranges=[DhcpCacheRange(uuid="n1", interface="lan", start_addr="192.0.2.160", end_addr="192.0.2.169", subnet_mask="", nosync=False, description="")])
    return HostDhcpCopy(host_id="h2", host_name="fw-2", fetched_at="2026-12-10T10:00:00+00:00", data=data)


def test_network_wide_free_addresses_know_what_the_other_firewall_uses():
    first, second = _copy(), _neighbour_copy()
    network = ipaddress.ip_network("192.0.2.0/24")
    alone = ai.free_addresses(first, network, 5)
    assert "192.0.2.4" in alone                                          # the bug: one firewall alone offers its neighbour's interface address as free
    entries = ai.dhcp_entries(first) + ai.dhcp_entries(second) + [_hit("192.0.2.5", source="firewall", name="fw-3"), _hit("192.0.2.6", source="dns_override", name="nas")]
    free = ai.free_in_network([first, second], entries, network, 5)
    assert free == ["192.0.2.2", "192.0.2.7", "192.0.2.8", "192.0.2.9", "192.0.2.10"]   # .1 and .3 (fw), .4 (fw-2), .5 (management), .6 (DNS entry) are taken
    assert not {"192.0.2.1", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6"} & set(free)
    # the pool of the OTHER firewall counts too
    many = ai.free_in_network([first, second], entries, network, 50)
    assert not any(160 <= int(a.split(".")[-1]) <= 169 for a in many) and not any(100 <= int(a.split(".")[-1]) <= 159 for a in many)
    assert ai.free_in_network([first, second], entries, network, 3, extra_used=[int(ipaddress.ip_address("192.0.2.7"))]) == ["192.0.2.2", "192.0.2.8", "192.0.2.9"]


def test_known_networks_come_from_enabled_interfaces_of_all_firewalls():
    found = ai.known_networks([_copy(), _neighbour_copy()])
    assert [(str(net), names, wan) for net, names, wan in found] == [("192.0.2.0/24", ["fw", "fw-2"], False), ("198.51.100.0/24", ["fw-2"], False)]      # the disabled interface is left out
    wan_copy = _neighbour_copy()
    wan_copy.data.interfaces[1].identifier = "wan"                      # 198.51.100.0/24 is a WAN network: listed after the LAN-side ones, flagged
    wan_copy.data.interfaces[0].addresses = ["10.10.10.4/24"]
    again = ai.known_networks([_copy(), wan_copy])
    assert [(str(net), wan) for net, _, wan in again] == [("10.10.10.0/24", False), ("192.0.2.0/24", False), ("198.51.100.0/24", True)]
    assert [c.host_name for c in ai.hosts_in_network([_copy(), _neighbour_copy()], ipaddress.ip_network("198.51.100.0/24"))] == ["fw-2"]


def test_every_source_becomes_entries_and_an_interface_address_that_is_a_vip_only_once():
    hits = ai.dhcp_entries(_copy())
    assert sorted((h.address, h.source) for h in hits) == sorted([
        ("192.0.2.1", "interface"), ("192.0.2.3", "vip"), ("192.0.2.30", "dnsmasq_host"), ("2001:db8::30", "dnsmasq_host"), ("192.0.2.140", "kea_reservation"),
        ("192.0.2.50", "isc_staticmap")])
    assert next(h for h in hits if h.source == "dnsmasq_host").name == "host-a.example.test"


def test_free_addresses_skip_pools_interfaces_vips_reservations():
    network = ipaddress.ip_network("192.0.2.0/24")
    # taken: .1 .3 interface/vip, .30 dnsmasq host, .50 ISC assignment, .140 Kea reservation; pools: .100-.109 (dnsmasq), .110-.129 (Kea), .150-.159 (ISC)
    free = ai.free_addresses(_copy(), network, 8)
    assert free == ["192.0.2.2", "192.0.2.4", "192.0.2.5", "192.0.2.6", "192.0.2.7", "192.0.2.8", "192.0.2.9", "192.0.2.10"]
    low = ai.free_addresses(_copy(), ipaddress.ip_network("192.0.2.0/26"), 50)
    assert {"192.0.2.1", "192.0.2.3", "192.0.2.30", "192.0.2.50", "192.0.2.0"}.isdisjoint(low) and "192.0.2.2" in low and "192.0.2.29" in low and "192.0.2.31" in low
    high = ai.free_addresses(_copy(), ipaddress.ip_network("192.0.2.128/25"), 50)
    assert "192.0.2.129" not in high and "192.0.2.140" not in high and not {f"192.0.2.{n}" for n in range(150, 160)} & set(high)       # Kea pool, reservation, ISC pool
    assert "192.0.2.130" in high and "192.0.2.149" in high and "192.0.2.160" in high
    assert ai.free_addresses(_copy(), ipaddress.ip_network("192.0.2.252/30"), 50) == ["192.0.2.253", "192.0.2.254"]      # no network and no broadcast address
    assert ai.free_addresses(_copy(), network, 3, extra_used=[int(ipaddress.ip_address("192.0.2.2"))])[0] == "192.0.2.4"      # an active lease is taken too


def test_pools_of_a_kea_text_in_every_notation():
    assert ai.parse_pools("192.0.2.10-192.0.2.20, 198.51.100.0/30\ngarbage; 192.0.2.30 - 192.0.2.25") == [
        (int(ipaddress.ip_address("192.0.2.10")), int(ipaddress.ip_address("192.0.2.20"))),
        (int(ipaddress.ip_address("198.51.100.0")), int(ipaddress.ip_address("198.51.100.3")))]


# ── the routes ──────────────────────────────────────────────────────────────────────────────────────────────────

async def _viewer(client, perms, name):
    assert (await client.post("/api/roles", json={"name": name, "permissions": perms})).status_code == 201
    return await _account(client, f"user-{name.lower()}", name.lower())


@pytest.mark.asyncio
async def test_role_without_hosts_read_gets_403(client, respx_mock):
    host_id, _ = await _world(client, respx_mock)
    nobody = await _viewer(client, ["policy.read"], "Nohosts")
    try:
        for path in ("/api/addresses?q=192.0.2.5", "/api/addresses/conflicts", "/api/addresses/leases?q=192.0.2.5", f"/api/hosts/{host_id}/dhcp/free?subnet=192.0.2.0/24"):
            denied = await nobody.get(path)
            assert denied.status_code == 403 and denied.json()["detail"]["code"] == "PERMISSION_MISSING", path
    finally:
        await nobody.aclose()


@pytest.mark.asyncio
async def test_a_reader_without_hosts_leases_sees_no_mac_and_no_isc_assignment(client, respx_mock):
    await _world(client, respx_mock)
    reader = await _viewer(client, ["hosts.read"], "Reader")
    try:
        body = (await reader.get("/api/addresses", params={"q": "192.0.2."})).json()
        sources = {h["source"] for h in body["hits"]}
        assert body["personal_data_included"] is False and {"kea_reservation", "dnsmasq_host", "interface", "vip", "dns_override"} <= sources
        assert "isc_staticmap" not in sources and all(h["mac"] is None for h in body["hits"])
        assert "00:00:5e:00:53" not in (await reader.get("/api/addresses", params={"q": "host-d"})).text
        assert (await reader.get("/api/addresses", params={"q": "00:00:5e:00:53:01"})).json()["hits"] == []
    finally:
        await reader.aclose()
    assert await _dhcp_events() == []                       # nothing personal was shown: nothing to audit


@pytest.mark.asyncio
async def test_a_caller_with_hosts_leases_sees_them_and_it_is_audited_without_the_query(client, respx_mock):
    host_id, _ = await _world(client, respx_mock)
    body = (await client.get("/api/addresses", params={"q": "00:00:5e:00:53:63"})).json()
    assert body["personal_data_included"] is True and [(h["address"], h["source"]) for h in body["hits"]] == [("192.0.2.50", "isc_staticmap")]
    (event,) = await _dhcp_events()
    assert (event.action, event.host_id, event.details) == ("addresses.search", host_id, {"rows": 1})
    stored = await _everything_stored() + await _inventory_text()
    assert "00:00:5e:00:53:63" in stored                 # configuration, as the cache holds it ...
    assert "00:00:5e:00:53:63" not in str(event.__dict__) and "q=" not in str(event.__dict__)      # ... but not in the audit entry


@pytest.mark.asyncio
async def test_sources_tell_how_old_the_data_is_and_where_isc_came_from(client, respx_mock):
    await _world(client, respx_mock)
    body = (await client.get("/api/addresses", params={"q": "192.0.2.5"})).json()
    (source,) = body["sources"]
    assert source["host_name"] == "fw-adr1" and source["fetched_at"] and source["isc_state"] == "ok" and source["isc_backup_at"]


@pytest.mark.asyncio
async def test_the_firewall_management_address_and_dns_overrides_are_found(client, respx_mock):
    await _world(client, respx_mock)
    body = (await client.get("/api/addresses", params={"q": "198.51.100.191"})).json()
    assert [(h["source"], h["name"]) for h in body["hits"]] == [("firewall", "fw-adr1")]
    dns = (await client.get("/api/addresses", params={"q": "example.test"})).json()["hits"]
    assert {"dns_override", "dnsmasq_host"} <= {h["source"] for h in dns}


@pytest.mark.asyncio
async def test_nat_targets_are_hits_only_for_a_role_that_reads_rules(client, respx_mock):
    await _world(client, respx_mock)
    async with SessionLocal() as db:
        db.add(PortForwardRule(config_key="pf1", description="web", interface="wan", destination_net="198.51.100.1", target="192.0.2.77"))
        await db.commit()
    assert [h["source"] for h in (await client.get("/api/addresses", params={"q": "192.0.2.77"})).json()["hits"]] == ["nat_target"]
    reader = await _viewer(client, ["hosts.read"], "Hostsonly")
    try:
        assert (await reader.get("/api/addresses", params={"q": "192.0.2.77"})).json()["hits"] == []
    finally:
        await reader.aclose()


@pytest.mark.asyncio
async def test_a_search_asks_no_firewall(client, respx_mock):
    await _world(client, respx_mock)
    calls = len(respx_mock.calls)
    await client.get("/api/addresses", params={"q": "192.0.2."})
    await client.get("/api/addresses/conflicts")
    assert len(respx_mock.calls) == calls


@pytest.mark.asyncio
async def test_the_built_entries_follow_the_stored_copy(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, base="https://198.51.100.189", name="fw-adr9")
    assert [h["address"] for h in (await client.get("/api/addresses", params={"q": "host-a.example.test"})).json()["hits"] if h["source"] == "dnsmasq_host"] == ["192.0.2.30"]
    from datetime import datetime, timezone
    from app.models.network_inventory import NetworkInventory
    async with SessionLocal() as db:
        row = await db.get(NetworkInventory, (uuid.UUID(host_id), "dhcp"))
        data = dict(row.data)
        data["dnsmasq_hosts"] = [{**data["dnsmasq_hosts"][0], "ip": "192.0.2.31"}]
        row.data, row.fetched_at = data, datetime.now(timezone.utc) + timedelta(seconds=5)
        await db.commit()
    assert [h["address"] for h in (await client.get("/api/addresses", params={"q": "host-a.example.test"})).json()["hits"] if h["source"] == "dnsmasq_host"] == ["192.0.2.31"]


@pytest.mark.asyncio
async def test_the_palette_reads_the_stored_data_only_when_a_firewall_changed(client, respx_mock):
    """Q7-06: the palette asks on every keystroke; the second ask reads host, time and error of the stored rows, not their data."""
    from sqlalchemy import event

    from app.database import engine
    host_id, _ = await _world(client, respx_mock, base="https://198.51.100.188", name="fw-adr8")
    statements: list[str] = []

    def spy(conn, cursor, statement, *rest):
        statements.append(statement)
    event.listen(engine.sync_engine, "before_cursor_execute", spy)
    try:
        async with SessionLocal() as db:
            first = await ai.load(db)
        assert any("network_inventory.data" in st for st in statements)        # the first ask builds the entries
        statements.clear()
        async with SessionLocal() as db:
            second = await ai.load(db)
        assert statements and not any("network_inventory.data" in st for st in statements)
        assert [(h.address, h.source) for h in second[0]] == [(h.address, h.source) for h in first[0]] and second[1][0] is first[1][0]
        # a changed stored copy (the DHCP side and the DNS side) is read again, and only that one
        from datetime import datetime, timezone

        from app.models.network_inventory import NetworkInventory
        async with SessionLocal() as db:
            for area in ("dhcp", "dns"):
                row = await db.get(NetworkInventory, (uuid.UUID(host_id), area))
                row.fetched_at = datetime.now(timezone.utc) + timedelta(seconds=9)
            await db.commit()
        statements.clear()
        async with SessionLocal() as db:
            await ai.load(db)
        assert sum("network_inventory.data" in st for st in statements) == 2
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", spy)


@pytest.mark.asyncio
async def test_the_palette_category_shows_no_personal_data(client, respx_mock):
    await _world(client, respx_mock)
    hits = (await client.get("/api/search", params={"q": "192.0.2.120", "categories": "addresses"})).json()
    assert [h["category"] for h in hits] == ["addresses"] and "00:00:5e" not in str(hits) and hits[0]["href"].startswith("/addresses?q=")
    assert hits[0]["source"] == "kea_reservation" and hits[0]["subtitle"] == "host-b · fw-adr1"           # a code: the interface says "Kea reservation" in its own language
    assert all(h["source"] is None for h in (await client.get("/api/search", params={"q": "fw-adr1", "categories": "hosts"})).json())
    assert (await client.get("/api/search", params={"q": "00:00:5e:00:53:63", "categories": "addresses"})).json() == []
    assert await _dhcp_events() == []


# ── live lease search ───────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_lease_search_is_audited_and_never_stored(client, respx_mock, caplog):
    caplog.set_level(logging.DEBUG)
    host_id, _ = await firewall(client, respx_mock, "https://198.51.100.192", "fw-adr2")
    respx_mock.get("https://198.51.100.192/api/dnsmasq/leases/search").mock(return_value=httpx.Response(200, json=_marked()))
    r = await client.get("/api/addresses/leases", params={"q": MARK_NAME, "host_ids": host_id})
    assert r.status_code == 200 and [(h["host_name"], h["lease"]["mac"]) for h in r.json()["hits"]] == [("fw-adr2", MARK_MAC)]
    (event,) = await _dhcp_events()
    assert (event.action, event.host_id, event.details) == ("addresses.lease_search", host_id, {"rows": 1, "services": ["dnsmasq"]})
    stored = await _everything_stored() + await _inventory_text()
    logged = "\n".join(r.getMessage() for r in caplog.records if "http://test/" not in r.getMessage())      # not the test client's own request line
    for marker in (MARK_MAC, MARK_NAME):
        assert marker not in stored and marker not in logged, f"{marker} reached the database or a log"


@pytest.mark.asyncio
async def test_lease_search_needs_hosts_leases_and_is_not_audited_when_refused(client, respx_mock):
    host_id, _ = await firewall(client, respx_mock, "https://198.51.100.193", "fw-adr3")
    nolease = await _viewer(client, ["hosts.read"], "Noleases")
    try:
        denied = await nolease.get("/api/addresses/leases", params={"q": "192.0.2.5", "host_ids": host_id})
        assert denied.status_code == 403 and denied.json()["detail"]["code"] == "PERMISSION_MISSING"
    finally:
        await nolease.aclose()
    assert await _dhcp_events() == []


@pytest.mark.asyncio
async def test_lease_search_is_throttled_per_firewall_and_refused_when_all_are(client, respx_mock):
    host_id, _ = await firewall(client, respx_mock, "https://198.51.100.194", "fw-adr4")
    respx_mock.get("https://198.51.100.194/api/dnsmasq/leases/search").mock(return_value=httpx.Response(200, json=_marked()))
    assert (await client.get("/api/addresses/leases", params={"q": "192.0.2", "host_ids": host_id})).status_code == 200
    again = await client.get("/api/addresses/leases", params={"q": "192.0.2", "host_ids": host_id})
    assert again.status_code == 429 and again.json()["detail"]["code"] == "DHCP_LEASES_THROTTLED"


@pytest.mark.asyncio
async def test_lease_search_reads_at_most_ten_firewalls_and_checks_the_ids(client, respx_mock):
    ids = ",".join(str(uuid.uuid4()) for _ in range(11))
    too_many = await client.get("/api/addresses/leases", params={"q": "192.0.2", "host_ids": ids})
    assert too_many.status_code == 400 and too_many.json()["detail"]["code"] == "ADDRESSES_TOO_MANY_HOSTS" and too_many.json()["detail"]["params"] == {"max": 10}
    bad = await client.get("/api/addresses/leases", params={"q": "192.0.2", "host_ids": "not-an-id"})
    assert bad.status_code == 400 and bad.json()["detail"]["code"] == "ADDRESSES_HOST_IDS_INVALID"
    assert (await client.get("/api/addresses/leases", params={"q": "1"})).status_code == 422


@pytest.mark.asyncio
async def test_a_switched_off_firewall_is_listed_not_read(client, respx_mock):
    host_id, routes = await firewall(client, respx_mock, "https://198.51.100.195", "fw-adr5")
    async with SessionLocal() as db:
        (await db.get(OpnsenseHost, uuid.UUID(host_id))).enabled = False
        await db.commit()
    r = await client.get("/api/addresses/leases", params={"q": "192.0.2", "host_ids": host_id})
    assert r.status_code == 200 and r.json()["unavailable"] == ["fw-adr5"] and r.json()["hits"] == []
    assert await _dhcp_events() == []


# ── free addresses ──────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_free_addresses_from_the_configuration_for_a_caller_without_hosts_leases(client, respx_mock):
    host_id, _ = await _world(client, respx_mock)
    reader = await _viewer(client, ["hosts.read"], "Freereader")
    try:
        body = (await reader.get(f"/api/hosts/{host_id}/dhcp/free", params={"subnet": "192.0.2.0/24", "count": 4})).json()
    finally:
        await reader.aclose()
    assert body["basis"] == "config_only" and body["subnet"] == "192.0.2.0/24" and body["fetched_at"]
    taken = {"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.30", "192.0.2.50", "192.0.2.120"}      # interface, CARP VIP, alias, dnsmasq host, ISC, Kea reservation
    assert len(body["addresses"]) == 4 and not taken & set(body["addresses"]) and not any(100 <= int(a.split(".")[-1]) <= 150 for a in body["addresses"])
    assert await _dhcp_events() == []


@pytest.mark.asyncio
async def test_free_addresses_with_hosts_leases_read_the_live_leases_audited(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, base="https://198.51.100.196", name="fw-adr6")
    respx_mock.get("https://198.51.100.196/api/dnsmasq/leases/search").mock(return_value=httpx.Response(200, json={"rows": [
        {"address": "192.0.2.4", "hwaddr": MARK_MAC, "hostname": MARK_NAME, "lease_type": "dynamic"}]}))
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/free", params={"subnet": "192.0.2.0/29", "count": 3})).json()
    assert body["basis"] == "with_leases" and body["addresses"] == ["192.0.2.5", "192.0.2.6"] and MARK_MAC not in str(body) and MARK_NAME not in str(body)
    (event,) = await _dhcp_events()
    assert event.action == "addresses.free" and event.details["rows"] >= 1 and "dnsmasq" in event.details["services"]
    again = (await client.get(f"/api/hosts/{host_id}/dhcp/free", params={"subnet": "192.0.2.0/29"})).json()
    assert again["basis"] == "leases_throttled" and "192.0.2.4" in again["addresses"]       # throttled: the answer says it is configuration only


@pytest.mark.asyncio
async def test_network_wide_free_addresses_route_offers_known_networks_and_needs_no_firewall(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, base="https://198.51.100.198", name="fw-adr8")
    reader = await _viewer(client, ["hosts.read"], "Netfree")
    try:
        nets = (await reader.get("/api/addresses/networks")).json()["networks"]
        mine = next(n for n in nets if n["network"] == "192.0.2.0/24")
        assert "fw-adr8" in mine["hosts"]
        body = (await reader.get("/api/addresses/free", params={"network": "192.0.2.0/24", "count": 4})).json()
        assert body["basis"] == "config_only" and body["subnet"] == "192.0.2.0/24" and "fw-adr8" in body["hosts"]
        taken = {"192.0.2.1", "192.0.2.3", "192.0.2.30", "192.0.2.50", "192.0.2.140"}
        assert len(body["addresses"]) == 4 and not taken & set(body["addresses"])
        assert (await reader.get("/api/addresses/free", params={"network": "2001:db8::/64"})).json()["detail"]["code"] == "ADDRESSES_SUBNET_INVALID"
        assert (await reader.get("/api/addresses/free", params={"network": "10.0.0.0/8"})).json()["detail"]["code"] == "ADDRESSES_SUBNET_TOO_LARGE"
    finally:
        await reader.aclose()
    assert await _dhcp_events() == []


@pytest.mark.asyncio
async def test_network_wide_free_addresses_with_hosts_leases_read_the_live_leases_audited(client, respx_mock):
    await _world(client, respx_mock, base="https://198.51.100.199", name="fw-adr9")
    respx_mock.get("https://198.51.100.199/api/dnsmasq/leases/search").mock(return_value=httpx.Response(200, json={"rows": [
        {"address": "192.0.2.4", "hwaddr": MARK_MAC, "hostname": MARK_NAME, "lease_type": "dynamic"}]}))
    body = (await client.get("/api/addresses/free", params={"network": "192.0.2.0/29", "count": 3})).json()
    assert body["basis"] == "with_leases" and "192.0.2.4" not in body["addresses"] and MARK_MAC not in str(body) and MARK_NAME not in str(body)
    (event,) = await _dhcp_events()
    assert event.action == "addresses.free" and event.details["rows"] >= 1
    again = (await client.get("/api/addresses/free", params={"network": "192.0.2.0/29"})).json()
    assert again["basis"] == "leases_throttled" and "192.0.2.4" in again["addresses"]


@pytest.mark.asyncio
async def test_free_addresses_refuse_what_they_cannot_answer(client, respx_mock):
    host_id, _ = await firewall(client, respx_mock, "https://198.51.100.197", "fw-adr7")
    code = lambda r: r.json()["detail"]["code"]  # noqa: E731
    never = await client.get(f"/api/hosts/{host_id}/dhcp/free", params={"subnet": "192.0.2.0/24"})
    assert never.status_code == 409 and code(never) == "ADDRESSES_NO_DATA"
    await _read(host_id)
    assert code(await client.get(f"/api/hosts/{host_id}/dhcp/free", params={"subnet": "2001:db8::/64"})) == "ADDRESSES_SUBNET_INVALID"
    assert code(await client.get(f"/api/hosts/{host_id}/dhcp/free", params={"subnet": "garbage"})) == "ADDRESSES_SUBNET_INVALID"
    big = await client.get(f"/api/hosts/{host_id}/dhcp/free", params={"subnet": "10.0.0.0/8"})
    assert big.status_code == 400 and code(big) == "ADDRESSES_SUBNET_TOO_LARGE" and big.json()["detail"]["params"] == {"min_prefix": 16}
    assert (await client.get(f"/api/hosts/{uuid.uuid4()}/dhcp/free", params={"subnet": "192.0.2.0/24"})).status_code == 404
    assert (await client.get(f"/api/hosts/{host_id}/dhcp/free", params={"subnet": "192.0.2.0/24", "count": 51})).status_code == 422
