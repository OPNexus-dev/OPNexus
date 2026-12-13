"""The DHCP inventory cache (1.44 Phase 2, P2-07): what is kept, what never is (leases, secrets), the limits, the job.

Answers come from tests/dhcp_world.py (documentation addresses only; the Kea reservation and the ISC assignment are rebuilt from the OPNsense source:
`derived`, UNCHECKED live)."""
import json
import os
import time
import uuid
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.models.network_inventory import NetworkInventory
from app.schemas.dhcp import HostDhcpData
from app.services import backup_store, dhcp_inventory as inv, dhcp_leases, dhcp_service, isc_source
from tests.dhcp_world import SECRET_MARKS, firewall, isc_active, isc_config_xml
from tests.opnsense_fixtures import load
from tests.test_dhcp_service import KEA

LEASE_PATHS = ("/dnsmasq/leases/search", "/kea/leases4/search")


@pytest.fixture(autouse=True)
def _clean(respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    for reset in (dhcp_service._cache, dhcp_leases._last_read, isc_source._isc_shared, inv._attempts):
        reset.clear()
    yield
    for reset in (dhcp_service._cache, dhcp_leases._last_read, isc_source._isc_shared, inv._attempts):
        reset.clear()


async def _read(host_id, **kw):
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid.UUID(host_id))
        return await inv.refresh_host(db, host, force=kw.pop("force", True))


async def _row(host_id):
    async with SessionLocal() as db:
        return await db.get(NetworkInventory, (uuid.UUID(host_id), "dhcp"))


def _snapshot(host_id, content: bytes, age: timedelta):
    name = backup_store.save_snapshot(uuid.UUID(host_id), content)
    stamp = time.time() - age.total_seconds()
    os.utime(backup_store._host_dir(uuid.UUID(host_id)) / name, (stamp, stamp))


# ── what is kept ────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_configuration_of_the_services_is_kept_whitelisted(client, respx_mock):
    host_id, _ = await firewall(client, respx_mock, "https://198.51.100.171", "fw-inv1")
    copy = await _read(host_id)
    data = copy.data
    assert copy.error is None and copy.fetched_at is not None and copy.host_name == "fw-inv1"
    assert [(i.identifier, i.addresses) for i in data.interfaces] == [("wan", ["203.0.113.10/24"]), ("lan", ["192.0.2.1/24"])]     # the CARP address is no interface address
    assert sorted((v.mode, v.address, v.vhid) for v in data.vips) == [("carp", "192.0.2.2/24", "10"), ("ipalias", "192.0.2.3/24", None)]
    assert [(h.host, h.ip, h.hwaddr) for h in data.dnsmasq_hosts] == [("host-a", "192.0.2.30", "00:00:5e:00:53:01")]
    assert [(s.subnet, s.pools) for s in data.kea_subnets] == [("192.0.2.0/24", "192.0.2.100-192.0.2.150")]
    assert [(r.ip_address, r.hw_address, r.hostname) for r in data.kea_reservations] == [("192.0.2.120", "00:00:5e:00:53:02", "host-b")]
    assert len(data.dnsmasq_ranges) == 2 and data.services.backend == "dnsmasq" and data.isc_state == "none" and data.isc == []


@pytest.mark.asyncio
async def test_no_secret_reaches_the_cache(client, respx_mock):
    host_id, _ = await firewall(client, respx_mock, "https://198.51.100.172", "fw-inv2", answers=isc_active())
    _snapshot(host_id, isc_config_xml().replace(b"</lan>", b"<ddnsdomainkey>ISC-DDNS-MARK</ddnsdomainkey><omapikey>ISC-OMAPI-MARK</omapikey></lan>", 1), timedelta(hours=1))
    await _read(host_id)
    stored = json.dumps((await _row(host_id)).data)
    for mark in (*SECRET_MARKS, "ISC-DDNS-MARK", "ISC-OMAPI-MARK"):
        assert mark not in stored


@pytest.mark.asyncio
async def test_dhcp_inventory_never_holds_lease_rows(client, respx_mock):
    leases = {path: respx_mock.get(f"https://198.51.100.173/api{path}").mock(return_value=httpx.Response(200, json={"rows": [
        {"address": "192.0.2.77", "hwaddr": "00:00:5e:00:53:77", "hostname": "lease-mark", "expire": 1797000000}]})) for path in LEASE_PATHS}
    host_id, routes = await firewall(client, respx_mock, "https://198.51.100.173", "fw-inv3", answers=isc_active())
    await _read(host_id)
    stored = json.dumps((await _row(host_id)).data)
    assert "lease-mark" not in stored and "00:00:5e:00:53:77" not in stored and "192.0.2.77" not in stored
    assert all(route.call_count == 0 for route in leases.values())               # the lease tables are not even asked for
    # the model has no field a lease could be put in
    fields = set(HostDhcpData.model_fields) | {name for model in (inv.DhcpCacheHost, inv.DhcpCacheRange, inv.DhcpCacheKeaReservation, inv.IscStaticMap)
                                              for name in model.model_fields}
    assert not {"expires_at", "expire", "ends", "state", "lease", "leases", "client_id", "duid", "online"} & fields


@pytest.mark.asyncio
async def test_the_kea_ha_switch_is_read_and_nothing_else_of_the_kea_settings(client, respx_mock):
    host_id, _ = await firewall(client, respx_mock, "https://198.51.100.187", "fw-inv-ha", answers={KEA: httpx.Response(200, json=load("kea_dhcpv4_get_ha"))})
    copy = await _read(host_id)
    assert copy.data.kea_ha is True and "this_server_name" not in json.dumps((await _row(host_id)).data)


# ── the ISC part comes from the local backup, never from a download ──────────────────────────────────────────────

@pytest.mark.asyncio
async def test_isc_comes_from_the_newest_local_backup_with_its_age(client, respx_mock):
    host_id, routes = await firewall(client, respx_mock, "https://198.51.100.174", "fw-inv4", answers=isc_active(),
                                     backup=httpx.Response(200, content=isc_config_xml()))
    _snapshot(host_id, isc_config_xml(), timedelta(hours=5))
    data = (await _read(host_id)).data
    assert data.isc_state == "ok" and data.isc_backup_at is not None
    assert [(i.if_, i.enabled, i.range_from, i.range_to) for i in data.isc] == [("lan", True, "192.0.2.100", "192.0.2.199")]
    assert data.isc[0].staticmaps[0].mac == "00:00:5e:00:53:63" and data.isc[0].staticmaps[0].ipaddr == "192.0.2.50"
    assert routes["/core/backup/download/this"].call_count == 0                    # the config.xml is never downloaded for the cache


@pytest.mark.asyncio
@pytest.mark.parametrize("age,state", [(None, "no_backup"), (timedelta(days=8), "too_old")])
async def test_isc_without_a_usable_backup_says_why(client, respx_mock, age, state):
    host_id, routes = await firewall(client, respx_mock, f"https://198.51.100.{175 if age is None else 176}", f"fw-inv5{state}", answers=isc_active(),
                                     backup=httpx.Response(200, content=isc_config_xml()))
    if age is not None:
        _snapshot(host_id, isc_config_xml(), age)
    data = (await _read(host_id)).data
    assert data.isc_state == state and data.isc == [] and routes["/core/backup/download/this"].call_count == 0


# ── failures, limits ────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_failed_read_keeps_the_last_copy_and_names_the_error(client, respx_mock):
    host_id, _ = await firewall(client, respx_mock, "https://198.51.100.177", "fw-inv6")
    assert (await _read(host_id)).error is None
    respx_mock.get("https://198.51.100.177/api/interfaces/overview/interfacesInfo").mock(return_value=httpx.Response(500, json={}))
    copy = await _read(host_id)
    assert copy.error == "unreachable" and copy.fetched_at is not None and copy.data.dnsmasq_hosts[0].host == "host-a"


@pytest.mark.asyncio
async def test_a_first_read_that_failed_is_remembered_as_never_read(client, respx_mock):
    host_id, _ = await firewall(client, respx_mock, "https://198.51.100.178", "fw-inv7")
    respx_mock.get("https://198.51.100.178/api/interfaces/overview/interfacesInfo").mock(return_value=httpx.Response(500, json={}))
    copy = await _read(host_id)
    assert copy.error == "unreachable" and copy.fetched_at is None and copy.data.interfaces == []


@pytest.mark.asyncio
async def test_too_large_is_not_stored(client, respx_mock, monkeypatch):
    host_id, _ = await firewall(client, respx_mock, "https://198.51.100.179", "fw-inv8")
    await _read(host_id)
    monkeypatch.setattr(inv, "MAX_JSON_BYTES", 200)
    copy = await _read(host_id)
    assert copy.error == "too_large" and copy.data.dnsmasq_hosts[0].host == "host-a"


def test_a_section_is_cut_at_the_row_limit(monkeypatch):
    monkeypatch.setattr(inv, "MAX_SECTION_ROWS", 2)
    from app.schemas.network import HostNetwork, NetDhcpHost
    rows = [NetDhcpHost(uuid=str(n), host=f"h{n}", domain="", ip=f"192.0.2.{n}", hwaddr="", lease_time="", description="") for n in range(1, 6)]
    net = HostNetwork(host_id="x", host_name="x", interfaces=[], vlans=[], vips=[], gateways=[], routes=[], dhcp_hosts=rows, management_device=None,
                      can_configure_interfaces=False, unavailable=["kea_subnets", "dns_hosts"])
    data = inv.build(net, None, None, None, "none", None)
    assert len(data.dnsmasq_hosts) == 2 and data.truncated == ["dhcp_hosts"] and data.unavailable == ["kea_subnets"]


def test_texts_are_cleaned_and_cut():
    from app.schemas.network import HostNetwork, NetDhcpHost
    row = NetDhcpHost(uuid="1", host="host‮-a\x00" + "x" * 400, domain="", ip="192.0.2.1", hwaddr="00:00:5E:00:53:0A", lease_time="", description="a\nb")
    net = HostNetwork(host_id="x", host_name="x", interfaces=[], vlans=[], vips=[], gateways=[], routes=[], dhcp_hosts=[row], management_device=None,
                      can_configure_interfaces=False, unavailable=[])
    host = inv.build(net, None, None, None, "none", None).dnsmasq_hosts[0]
    assert host.host.startswith("host-a") and len(host.host) == 253 and "‮" not in host.host and host.description == "ab" and host.hwaddr == "00:00:5e:00:53:0a"


# ── cache, job, removal ─────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_read_within_60_seconds_is_answered_from_the_cache(client, respx_mock):
    host_id, routes = await firewall(client, respx_mock, "https://198.51.100.180", "fw-inv9")
    await _read(host_id)
    calls = sum(route.call_count for route in routes.values())
    again = await _read(host_id, force=False)
    assert again.error is None and sum(route.call_count for route in routes.values()) == calls


@pytest.mark.asyncio
async def test_the_job_reads_enabled_firewalls_and_survives_a_broken_one(client, respx_mock):
    good, _ = await firewall(client, respx_mock, "https://198.51.100.181", "fw-inv-a")
    bad, _ = await firewall(client, respx_mock, "https://198.51.100.182", "fw-inv-b")
    off, _ = await firewall(client, respx_mock, "https://198.51.100.183", "fw-inv-c")
    respx_mock.get("https://198.51.100.182/api/interfaces/overview/interfacesInfo").mock(return_value=httpx.Response(500, json={}))
    async with SessionLocal() as db:
        (await db.get(OpnsenseHost, uuid.UUID(off))).enabled = False
        await db.commit()
        assert await inv.refresh_all(db) == 2
    assert (await _row(good)).error is None and (await _row(bad)).error == "unreachable" and await _row(off) is None


@pytest.mark.asyncio
async def test_the_job_reads_on_when_one_firewall_raises_something_unexpected(client, respx_mock, monkeypatch):
    first, _ = await firewall(client, respx_mock, "https://198.51.100.185", "fw-inv-e")
    second, _ = await firewall(client, respx_mock, "https://198.51.100.186", "fw-inv-f")
    real = inv.refresh_host

    async def refresh(db, host, force=False):
        if host.name == "fw-inv-e":
            raise RuntimeError("a bug in one answer")
        return await real(db, host, force=force)
    monkeypatch.setattr(inv, "refresh_host", refresh)
    async with SessionLocal() as db:
        assert await inv.refresh_all(db) == 2
    assert await _row(first) is None and (await _row(second)).error is None


@pytest.mark.asyncio
async def test_a_failing_dns_refresh_does_not_skip_the_dhcp_side_of_the_loop(monkeypatch):
    import asyncio
    from types import SimpleNamespace

    from app import main
    calls = []
    sleeps = []

    async def dns_boom(db):
        raise RuntimeError("the DNS side failed")

    async def dhcp_ok(db):
        calls.append("dhcp")

    async def checkpoint():
        calls.append("checkpoint")

    async def fake_sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) > 1:
            raise asyncio.CancelledError
    monkeypatch.setattr(main.dns_inventory, "refresh_all", dns_boom)
    monkeypatch.setattr(main.dhcp_inventory, "refresh_all", dhcp_ok)
    monkeypatch.setattr(main.leader, "checkpoint", checkpoint)
    monkeypatch.setattr(main, "asyncio", SimpleNamespace(sleep=fake_sleep))
    with pytest.raises(asyncio.CancelledError):
        await main._network_inventory_loop()
    assert calls == ["checkpoint", "dhcp"]


@pytest.mark.asyncio
async def test_the_loop_of_the_network_inventory_reads_the_dhcp_side_too():
    import inspect
    from app import main
    assert "dhcp_inventory.refresh_all(db)" in inspect.getsource(main._network_inventory_loop)


@pytest.mark.asyncio
async def test_dhcp_cache_row_is_removed_with_the_host(client, respx_mock):
    host_id, _ = await firewall(client, respx_mock, "https://198.51.100.184", "fw-inv-d")
    await _read(host_id)
    assert await _row(host_id) is not None
    assert (await client.delete(f"/api/hosts/{host_id}", params={"confirm_name": "fw-inv-d"})).status_code == 204
    assert await _row(host_id) is None
    async with SessionLocal() as db:
        assert not (await db.scalars(select(NetworkInventory).where(NetworkInventory.host_id == uuid.UUID(host_id)))).all()


@pytest.mark.asyncio
async def test_cached_lists_enabled_firewalls_and_the_never_read_ones(client, respx_mock):
    read, _ = await firewall(client, respx_mock, "https://198.51.100.185", "fw-inv-e")
    never, _ = await firewall(client, respx_mock, "https://198.51.100.186", "fw-inv-f")
    await _read(read)
    async with SessionLocal() as db:
        every = {c.host_name: c for c in await inv.cached(db)}
        only = await inv.cached(db, [uuid.UUID(read)])
    assert every["fw-inv-e"].fetched_at is not None and every["fw-inv-f"].fetched_at is None and every["fw-inv-f"].data.interfaces == []
    assert [c.host_name for c in only] == ["fw-inv-e"]
