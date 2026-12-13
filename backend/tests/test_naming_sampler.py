"""The name and address sampler (1.44 Phase 2, P2-08): pool sizes and use, Unbound sums, privacy (numbers only), the alarm with its hysteresis, the
metrics, the two usage routes, the setting and the leader loop.

Only documentation addresses (192.0.2.0/24, 198.51.100.0/24) and MAC addresses of the range 00:00:5e:00:53:xx. The lease rows are built from the shapes of
the fixtures kea_leases4_search / dnsmasq_leases_search / isc_leases_search; UNCHECKED live (live step L-A, test-fw-3)."""
import asyncio
import inspect
import logging
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import delete, select, text

from app import leader, runtime_settings
from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.models.host import OpnsenseHost
from app.models.naming_sample import NamingSample
from app.models.network_inventory import NetworkInventory
from app.models.notification import NotificationProblem
from app.schemas.dhcp import (
    DhcpCacheIscInterface, DhcpCacheKeaSubnet, DhcpCacheRange, DhcpServices, DhcpServiceState, HostDhcpCopy, HostDhcpData, IscStaticMap,
    NetLease,
)
from app.services import dhcp_leases, naming_sampler as ns, notification_checks, notification_dedup, opnsense_client
from app.services.opnsense_client import OpnsenseAPIError
from tests.test_api_tokens import _bearer, _make
from tests.test_metrics import _parse
from tests.test_rules import _create_host

MARK_MAC = "00:00:5e:00:53:99"                 # markers of a lease: they must turn up nowhere in the database, a log line or an answer
MARK_NAME = "device-zz.example.test"
MARK_ADDR = "192.0.2.77"


@pytest.fixture(autouse=True)
def _clean(respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    dhcp_leases._last_read.clear()
    yield
    dhcp_leases._last_read.clear()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _state(installed=True, enabled=True) -> DhcpServiceState:
    return DhcpServiceState(installed=installed, enabled=enabled if installed else None, running=enabled if installed else None, interfaces=[])


def _services(kea=False, dnsmasq=False, isc=False) -> DhcpServices:
    return DhcpServices(backend="mixed", dnsmasq=_state(dnsmasq, dnsmasq), kea=_state(kea, kea), isc=_state(isc, isc), unavailable=[])


def _kea_subnet(subnet="198.51.100.0/24", pools="198.51.100.100-198.51.100.199") -> DhcpCacheKeaSubnet:
    return DhcpCacheKeaSubnet(uuid="s1", subnet=subnet, pools=pools, description="")


def _range(start="192.0.2.50", end="192.0.2.59", interface="lan") -> DhcpCacheRange:
    return DhcpCacheRange(uuid="r1", interface=interface, start_addr=start, end_addr=end, subnet_mask="", nosync=False, description="")


def _isc_if(if_="lan", first="192.0.2.100", last="192.0.2.199", enabled=True) -> DhcpCacheIscInterface:
    return DhcpCacheIscInterface(if_=if_, enabled=enabled, range_from=first, range_to=last,
                                 staticmaps=[IscStaticMap(mac="00:00:5e:00:53:05", ipaddr="192.0.2.5", hostname="host-d.example.test", description="", own_dns=False)])


# ── pools from the cache (pure) ───────────────────────────────────────────────────────────────────────────────────

def test_a_kea_pool_in_a_dash_range_and_in_cidr_form_counts_both_ends():
    data = HostDhcpData(services=_services(kea=True), kea_subnets=[_kea_subnet(pools="198.51.100.10-198.51.100.19\n198.51.100.64/30")])
    (pool,) = ns.pools_of(data)
    assert pool.service == "kea" and pool.key == "kea:198.51.100.0/24"
    assert pool.size == 10 + 4                                  # a-b is inclusive; the CIDR pool is the whole /30


def test_overlapping_pools_of_one_subnet_are_counted_once():
    data = HostDhcpData(services=_services(kea=True), kea_subnets=[_kea_subnet(pools="198.51.100.10-198.51.100.19, 198.51.100.15-198.51.100.24")])
    assert ns.pools_of(data)[0].size == 15


def test_a_dnsmasq_range_and_an_isc_range_are_pools_and_an_ipv6_range_is_not_measurable():
    data = HostDhcpData(services=_services(dnsmasq=True, isc=True), dnsmasq_ranges=[_range(), _range("::1000", "::2000")], isc=[_isc_if()])
    pools = {p.key: p for p in ns.pools_of(data)}
    assert pools["dnsmasq:lan:192.0.2.50-192.0.2.59"].size == 10
    assert pools["dnsmasq:lan:::1000-::2000"].size is None and pools["dnsmasq:lan:::1000-::2000"].spans == ()
    assert pools["isc:lan:192.0.2.100-192.0.2.199"].size == 100


def test_a_service_that_is_off_or_unknown_has_no_pool_and_a_disabled_isc_interface_neither():
    data = HostDhcpData(services=_services(kea=True), kea_subnets=[_kea_subnet()], dnsmasq_ranges=[_range()], isc=[_isc_if(), _isc_if("opt1", enabled=False)])
    assert [p.service for p in ns.pools_of(data)] == ["kea"]            # dnsmasq and ISC are not installed here
    off = HostDhcpData(services=DhcpServices(backend="kea", dnsmasq=_state(True, False), kea=_state(True, True), isc=_state(None), unavailable=[]),
                       kea_subnets=[_kea_subnet()], dnsmasq_ranges=[_range()], isc=[_isc_if()])
    assert [p.service for p in ns.pools_of(off)] == ["kea"]             # dnsmasq switched off, ISC unknown
    assert ns.pools_of(HostDhcpData(kea_subnets=[_kea_subnet()])) == []   # no service state at all


def test_a_range_with_nothing_in_it_and_a_subnet_without_pools_are_left_out():
    data = HostDhcpData(services=_services(kea=True, dnsmasq=True), kea_subnets=[_kea_subnet(pools="")], dnsmasq_ranges=[_range("", "")])
    assert ns.pools_of(data) == []


def test_used_counts_only_addresses_inside_and_both_ends_belong_to_the_pool():
    pool = ns.Pool("dnsmasq", "k", ((100, 109),))
    assert ns.count_used(pool, {99, 100, 105, 109, 110}) == 3        # the first and the last address of the pool are inside; 99 and 110 are not


def test_an_ended_lease_and_an_ipv6_lease_do_not_count_and_an_address_counts_once():
    now = _now()

    def lease(address, backend="kea", ends=None):
        return NetLease(backend=backend, interface="", address=address, mac="", vendor="", hostname="", expires_at=ends, kind="dynamic", online=None)
    got = ns.active_addresses([
        lease("192.0.2.10"), lease("192.0.2.10"), lease("192.0.2.11", ends=now + timedelta(hours=1)), lease("192.0.2.12", ends=now - timedelta(seconds=1)),
        lease("2001:db8::1"), lease("192.0.2.20", backend="isc"), lease("192.0.2.21", ends=now),
    ], now)
    assert got["kea"] == {int(__import__("ipaddress").ip_address(a)) for a in ("192.0.2.10", "192.0.2.11")}
    assert len(got["isc"]) == 1 and got["dnsmasq"] == set()


# ── the alarm decision (pure) ─────────────────────────────────────────────────────────────────────────────────────

def _s(used, size=100, minutes_ago=0, key="kea:198.51.100.0/24", host=None) -> NamingSample:
    return NamingSample(host_id=host or uuid.uuid4(), sampled_at=_now() - timedelta(minutes=minutes_ago), kind="dhcp_pool", key=key, size=size, used=used)


@pytest.mark.parametrize("newest, older, was_open, threshold, expected", [
    (90, 91, False, 90, True),        # two samples at or above the threshold: the boundary itself counts
    (89, 95, False, 90, False),       # the newest is below
    (95, 89, False, 90, False),       # the one before is below: one sample over the line is not enough
    (95, None, False, 90, None),      # only one sample: cannot tell yet
    (86, 95, True, 90, True),         # open: stays open down to threshold - 5 (85), hysteresis
    (85, 95, True, 90, True),         # ... and 85 itself is still inside
    (84, 95, True, 90, False),        # ... below it closes
    (86, 86, False, 90, False),       # not open: 86 never opens it
    (60, 60, False, 50, True),        # the threshold is the setting (50 to 99)
    (99, 99, False, 99, True),
])
def test_two_samples_over_threshold_open_and_hysteresis_closes(newest, older, was_open, threshold, expected):
    rows = [_s(newest)] + ([_s(older, minutes_ago=5)] if older is not None else [])
    assert ns.pool_verdict(rows, threshold, was_open) is expected


def test_a_sample_that_was_not_counted_neither_opens_nor_closes():
    assert ns.pool_verdict([_s(None), _s(99, minutes_ago=5)], 90, False) is None
    assert ns.pool_verdict([_s(None), _s(99, minutes_ago=5)], 90, True) is None
    assert ns.pool_verdict([_s(95), _s(None, minutes_ago=5)], 90, False) is None
    assert ns.pool_verdict([_s(95, size=None), _s(95, minutes_ago=5)], 90, False) is None
    assert ns.pool_verdict([], 90, True) is None


# ── a round against mocked firewalls ──────────────────────────────────────────────────────────────────────────────

def _ts(delta=timedelta(hours=1)) -> int:
    return int((_now() + delta).timestamp())


def kea_row(address, state=0, **over):
    return {"address": address, "hwaddr": MARK_MAC, "hostname": MARK_NAME, "state": state, "expire": _ts(), "if_descr": "LAN", "lease_type": "dynamic", **over}


def dnsmasq_row(address, **over):
    return {"address": address, "hwaddr": MARK_MAC, "hostname": MARK_NAME, "expire": _ts(), "if_descr": "LAN", "lease_type": "dynamic", **over}


def isc_row(address, ends=None, **over):
    return {"address": address, "mac": MARK_MAC, "hostname": MARK_NAME, "ends": (ends or _now() + timedelta(hours=1)).strftime("%Y/%m/%d %H:%M:%S"),
            "status": "online", "type": "dynamic", "binding": "active", "if_descr": "LAN", **over}      # `binding` is what makes an ISC row a lease (live L-A1)


def _serve(monkeypatch, *, kea=None, dnsmasq=None, isc=None, stats="ok"):
    """What the firewall answers: a list of rows or an Exception per lease search, and the Unbound statistics."""
    calls = []

    def lease_answer(name, rows):
        async def answer(host, row_count=-1):
            calls.append(name)
            if isinstance(rows, Exception):
                raise rows
            return {"rows": rows or []}
        return answer

    async def unbound_stats(host):
        calls.append("stats")
        if isinstance(stats, Exception):
            raise stats
        if stats == "failed":
            return {"status": "failed"}
        return {"status": "ok", "data": {"total": {"num": {"queries": 1000, "cachehits": 250, "cachemiss": 750}}}}
    monkeypatch.setattr(opnsense_client, "kea_leases4", lease_answer("kea", kea))
    monkeypatch.setattr(opnsense_client, "dnsmasq_leases", lease_answer("dnsmasq", dnsmasq))
    monkeypatch.setattr(opnsense_client, "isc_leases", lease_answer("isc", isc))
    monkeypatch.setattr(opnsense_client, "unbound_stats", unbound_stats)
    return calls


async def _host(client, name="fw-s1") -> str:
    return (await _create_host(client, name, f"https://{name}.test"))["id"]


async def _cache(host_id, data: HostDhcpData | None, *, fetched=True):
    async with SessionLocal() as db:
        db.add(NetworkInventory(host_id=host_id, area="dhcp", data=data.model_dump(mode="json") if data else {}, fetched_at=_now() if fetched else None))
        await db.commit()


async def _round(host_id) -> int:
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid.UUID(host_id))
        return await ns.sample_host(db, host, await db.get(NetworkInventory, (host.id, "dhcp")))


async def _samples(kind=None) -> dict[str, NamingSample]:
    async with SessionLocal() as db:
        query = select(NamingSample) if kind is None else select(NamingSample).where(NamingSample.kind == kind)
        return {f"{row.kind}/{row.key}": row for row in (await db.scalars(query)).all()}


def _world(**over) -> HostDhcpData:
    base = dict(services=_services(kea=True, dnsmasq=True, isc=True), kea_subnets=[_kea_subnet()], dnsmasq_ranges=[_range()], isc=[_isc_if()])
    return HostDhcpData(**{**base, **over})


@pytest.mark.asyncio
async def test_a_round_measures_every_pool_of_every_service_and_the_unbound_sums(client, monkeypatch):
    host_id = await _host(client)
    await _cache(host_id, _world())
    _serve(monkeypatch,
           kea=[kea_row("198.51.100.100"), kea_row("198.51.100.199"), kea_row("198.51.100.200"), kea_row("198.51.100.50"), kea_row("198.51.100.150", state=1)],
           dnsmasq=[dnsmasq_row("192.0.2.50"), dnsmasq_row("192.0.2.59"), dnsmasq_row("192.0.2.60")],
           isc=[isc_row("192.0.2.100"), isc_row("192.0.2.150"), isc_row("192.0.2.151", ends=_now() - timedelta(minutes=1)), isc_row("192.0.2.5"),
                {"address": "192.0.2.120", "mac": MARK_MAC, "hostname": MARK_NAME, "ends": "", "starts": "", "status": "offline", "state": "active", "type": "static", "if_descr": "LAN"}])
    assert await _round(host_id) == 1 + 3 + 3
    got = await _samples()
    kea = got["dhcp_pool/kea:198.51.100.0/24"]
    assert (kea.size, kea.used) == (100, 2)                        # .100 and .199 (both ends); .200 and .50 are outside; the lease in state 1 is no lease
    dns = got["dhcp_pool/dnsmasq:lan:192.0.2.50-192.0.2.59"]
    assert (dns.size, dns.used) == (10, 2)                         # .60 is one past the end
    isc = got["dhcp_pool/isc:lan:192.0.2.100-192.0.2.199"]
    assert (isc.size, isc.used) == (100, 2)                        # the ended lease, the one outside and the static assignment inside (no binding: a row of the configuration) do not count
    assert (got["dhcp_service/kea"].value1, got["dhcp_service/dnsmasq"].value1, got["dhcp_service/isc"].value1) == (4, 3, 3)
    assert (got["dns/unbound"].value1, got["dns/unbound"].value2) == (1000, 250)
    assert all(row.host_id == uuid.UUID(host_id) for row in got.values())


@pytest.mark.asyncio
async def test_sampler_stores_no_lease_field(client, monkeypatch, caplog):
    """Only numbers reach the database: no MAC address, no name, no address of a lease; nor a log line (also not when a read fails)."""
    caplog.set_level(logging.DEBUG)
    host_id = await _host(client)
    await _cache(host_id, _world())
    _serve(monkeypatch, kea=[kea_row(MARK_ADDR), kea_row("198.51.100.101")], dnsmasq=OpnsenseAPIError(f"boom {MARK_MAC} {MARK_NAME} {MARK_ADDR}"),
           isc=[isc_row(MARK_ADDR)])
    await _round(host_id)
    async with SessionLocal() as db:
        tables = [t for t in (await db.execute(text("select tablename from pg_tables where schemaname = current_schema()"))).scalars()]
        everything = []
        for table in tables:
            everything += [str(row) for row in (await db.execute(text(f'select * from "{table}"'))).all()]
    stored = "\n".join(everything)
    assert "naming_samples" in tables and (await _samples())
    for marker in (MARK_MAC, MARK_NAME, MARK_ADDR):
        assert marker not in stored, f"{marker} reached the database"
        assert marker not in caplog.text, f"{marker} reached a log line"
    assert {c.name for c in NamingSample.__table__.columns} == {"id", "host_id", "sampled_at", "kind", "key", "size", "used", "value1", "value2"}


@pytest.mark.asyncio
async def test_a_service_that_does_not_answer_gives_unknown_use_for_its_pools_only(client, monkeypatch):
    host_id = await _host(client)
    await _cache(host_id, _world())
    _serve(monkeypatch, kea=OpnsenseAPIError("down"), dnsmasq=[dnsmasq_row("192.0.2.51")], isc=[])
    await _round(host_id)
    got = await _samples()
    assert got["dhcp_pool/kea:198.51.100.0/24"].used is None and got["dhcp_pool/kea:198.51.100.0/24"].size == 100
    assert got["dhcp_pool/dnsmasq:lan:192.0.2.50-192.0.2.59"].used == 1
    assert got["dhcp_pool/isc:lan:192.0.2.100-192.0.2.199"].used == 0
    assert "dhcp_service/kea" not in got and got["dhcp_service/isc"].value1 == 0


@pytest.mark.asyncio
async def test_more_leases_than_one_read_holds_gives_no_number_instead_of_a_wrong_one(client, monkeypatch):
    host_id = await _host(client)
    await _cache(host_id, _world(services=_services(kea=True), dnsmasq_ranges=[], isc=[]))
    _serve(monkeypatch, kea=[kea_row(f"198.51.100.{100 + i % 100}") for i in range(dhcp_leases.MAX_ROWS + 1)])
    await _round(host_id)
    got = await _samples()
    assert got["dhcp_pool/kea:198.51.100.0/24"].used is None and "dhcp_service/kea" not in got


@pytest.mark.asyncio
async def test_a_range_that_is_not_ipv4_is_written_as_not_measurable_and_asks_no_service(client, monkeypatch):
    host_id = await _host(client)
    await _cache(host_id, HostDhcpData(services=_services(dnsmasq=True), dnsmasq_ranges=[_range("::1000", "::2000")]))
    calls = _serve(monkeypatch, stats="failed")
    await _round(host_id)
    row = (await _samples())["dhcp_pool/dnsmasq:lan:::1000-::2000"]
    assert (row.size, row.used) == (None, None)
    assert "dnsmasq" not in calls                                   # nothing to count: no lease search


@pytest.mark.asyncio
async def test_only_services_with_a_pool_are_asked_for_leases(client, monkeypatch):
    host_id = await _host(client)
    await _cache(host_id, _world(dnsmasq_ranges=[], isc=[]))
    calls = _serve(monkeypatch, kea=[kea_row("198.51.100.100")])
    await _round(host_id)
    assert sorted(calls) == ["kea", "stats"]


@pytest.mark.asyncio
async def test_a_failing_statistics_call_leaves_only_the_unbound_row_out_the_pools_are_measured(client, monkeypatch):
    """Not only a 403: a 5xx or a timeout of the Unbound call must not stop the DHCP part of the round."""
    host_id = await _host(client)
    await _cache(host_id, _world(services=_services(kea=True), dnsmasq_ranges=[], isc=[]))
    calls = _serve(monkeypatch, kea=[kea_row("198.51.100.100")], stats=OpnsenseAPIError("timeout"))
    assert await _round(host_id) == 2                                   # the pool and the lease count of Kea
    got = await _samples()
    assert sorted(calls) == ["kea", "stats"] and "dns/unbound" not in got and got["dhcp_pool/kea:198.51.100.0/24"].used == 1


@pytest.mark.asyncio
async def test_one_service_with_too_many_leases_spoils_only_its_own_pools(client, monkeypatch):
    host_id = await _host(client)
    await _cache(host_id, _world(services=_services(kea=True, dnsmasq=True), isc=[]))
    _serve(monkeypatch, kea=[kea_row(f"198.51.100.{100 + i % 100}") for i in range(dhcp_leases.MAX_ROWS + 1)],
           dnsmasq=[dnsmasq_row("192.0.2.50"), dnsmasq_row("192.0.2.51")])
    await _round(host_id)
    got = await _samples()
    assert got["dhcp_pool/kea:198.51.100.0/24"].used is None and "dhcp_service/kea" not in got
    assert got["dhcp_pool/dnsmasq:lan:192.0.2.50-192.0.2.59"].used == 2 and got["dhcp_service/dnsmasq"].value1 == 2     # the other service is still counted


@pytest.mark.asyncio
async def test_an_absurd_range_and_a_pool_outside_its_subnet_cannot_fail_the_round(client, monkeypatch):
    host_id = await _host(client)
    await _cache(host_id, _world(services=_services(kea=True, dnsmasq=True), isc=[], dnsmasq_ranges=[_range("0.0.0.0", "255.255.255.255")],
                                 kea_subnets=[_kea_subnet(pools="198.51.100.200-198.51.101.50")]))
    _serve(monkeypatch, kea=[kea_row("198.51.100.210"), kea_row("198.51.101.10")], dnsmasq=[dnsmasq_row("192.0.2.50")])
    assert await _round(host_id) >= 4
    got = await _samples()
    assert got["dhcp_pool/dnsmasq:lan:0.0.0.0-255.255.255.255"].size == ns.MAX_POOL_SIZE         # the column is 32 bit: the size is cut, the round goes on
    assert got["dhcp_pool/dnsmasq:lan:0.0.0.0-255.255.255.255"].used == 1
    kea = got["dhcp_pool/kea:198.51.100.0/24"]
    assert (kea.size, kea.used) == (56, 1)                                                      # .200 to .255 only: the part outside the subnet is not a pool


@pytest.mark.asyncio
async def test_a_firewall_that_takes_longer_than_its_budget_is_given_up_and_the_next_one_is_sampled(client, monkeypatch, caplog):
    first, second = await _host(client, "fw-a"), await _host(client, "fw-b")
    for host_id in (first, second):
        await _cache(host_id, _world(services=_services(kea=True), dnsmasq_ranges=[], isc=[]))
    real = ns.sample_host

    async def slow_for_a(db, host, row, at=None):
        if host.name == "fw-a":
            await asyncio.sleep(1.5)
        return await real(db, host, row, at)
    monkeypatch.setattr(ns, "sample_host", slow_for_a)
    monkeypatch.setattr(ns, "HOST_BUDGET_SECONDS", 0.5)
    _serve(monkeypatch, kea=[kea_row("198.51.100.100")])
    async with SessionLocal() as db:
        result = await ns.sample_all(db)
    assert result == {"hosts": 2, "sampled": 1, "failed": 1}
    assert {r.host_id for r in (await _samples()).values()} == {uuid.UUID(second)}


@pytest.mark.asyncio
async def test_a_round_gives_every_firewall_the_budget_of_ninety_seconds_and_reads_the_cache_once(client, monkeypatch):
    first, second = await _host(client, "fw-a"), await _host(client, "fw-b")
    for host_id in (first, second):
        await _cache(host_id, _world(services=_services(kea=True), dnsmasq_ranges=[], isc=[]))
    _serve(monkeypatch, kea=[])
    timeouts, loads = [], []
    real_wait, real_rows = asyncio.wait_for, ns.dhcp_inventory.cached_rows

    async def wait_for(awaitable, timeout):
        timeouts.append(timeout)
        return await real_wait(awaitable, timeout)

    async def cached_rows(db, host_ids=None):
        loads.append(host_ids)
        return await real_rows(db, host_ids)
    monkeypatch.setattr(ns.asyncio, "wait_for", wait_for)
    monkeypatch.setattr(ns.dhcp_inventory, "cached_rows", cached_rows)
    async with SessionLocal() as db:
        assert (await ns.sample_all(db))["sampled"] == 2
    assert timeouts == [90, 90] and len(loads) == 1                       # one load for the whole round, not one per firewall


@pytest.mark.asyncio
async def test_a_refused_statistics_call_does_not_stop_the_pools_and_unbound_off_writes_no_dns_row(client, monkeypatch):
    host_id = await _host(client)
    await _cache(host_id, _world(services=_services(kea=True), dnsmasq_ranges=[], isc=[]))
    _serve(monkeypatch, kea=[kea_row("198.51.100.100")], stats=opnsense_client.OpnsenseForbiddenError("403"))
    await _round(host_id)
    got = await _samples()
    assert "dns/unbound" not in got and got["dhcp_pool/kea:198.51.100.0/24"].used == 1
    _serve(monkeypatch, kea=[], stats="failed")
    await _round(host_id)
    assert "dns/unbound" not in await _samples("dns")


@pytest.mark.asyncio
async def test_no_cache_yet_means_no_pool_but_the_unbound_sums_are_taken(client, monkeypatch):
    host_id = await _host(client)
    _serve(monkeypatch)
    await _round(host_id)
    assert list(await _samples()) == ["dns/unbound"]
    async with SessionLocal() as db:
        await db.execute(delete(NamingSample))
        await db.commit()
    await _cache(host_id, _world(), fetched=False)                  # a cache row that was never read successfully holds no pools
    await _round(host_id)
    assert list(await _samples()) == ["dns/unbound"]


@pytest.mark.asyncio
async def test_sample_all_goes_firewall_after_firewall_and_one_failure_does_not_stop_the_others(client, monkeypatch, caplog):
    first, second = await _host(client, "fw-a"), await _host(client, "fw-b")
    for host_id in (first, second):
        await _cache(host_id, _world(services=_services(kea=True), dnsmasq_ranges=[], isc=[]))
    order = []
    real = ns.sample_host

    async def flaky(db, host, row, at=None):
        order.append(host.name)
        if host.name == "fw-a":
            raise RuntimeError(f"boom {MARK_MAC}")
        return await real(db, host, row, at)
    monkeypatch.setattr(ns, "sample_host", flaky)
    _serve(monkeypatch, kea=[kea_row("198.51.100.100")])
    async with SessionLocal() as db:
        result = await ns.sample_all(db)
    assert order == ["fw-a", "fw-b"] and result == {"hosts": 2, "sampled": 1, "failed": 1}
    assert {r.host_id for r in (await _samples()).values()} == {uuid.UUID(second)}
    assert "RuntimeError" in caplog.text and MARK_MAC not in caplog.text        # the class is named, never the text of the error


@pytest.mark.asyncio
async def test_a_disabled_firewall_is_not_asked(client, monkeypatch):
    host_id = await _host(client)
    await _cache(host_id, _world())
    calls = _serve(monkeypatch)
    async with SessionLocal() as db:
        (await db.get(OpnsenseHost, uuid.UUID(host_id))).enabled = False
        await db.commit()
        assert (await ns.sample_all(db))["hosts"] == 0
    assert calls == []


@pytest.mark.asyncio
async def test_rows_go_with_their_firewall_and_old_rows_are_pruned(client, monkeypatch):
    host_id = await _host(client)
    async with SessionLocal() as db:
        for days in (0, 40):
            db.add(NamingSample(host_id=host_id, sampled_at=_now() - timedelta(days=days), kind="dns", key="unbound", value1=1, value2=1))
        await db.commit()
        assert await ns.prune_old_samples(db, 30) == 1
        left = (await db.scalars(select(NamingSample))).all()
        assert len(left) == 1 and (_now() - left[0].sampled_at) < timedelta(days=1)   # the recent one stays, the old one goes
        await db.execute(delete(OpnsenseHost).where(OpnsenseHost.id == uuid.UUID(host_id)))
        await db.commit()
        assert (await db.scalars(select(NamingSample))).all() == []


# ── the leader loop ───────────────────────────────────────────────────────────────────────────────────────────────

class _Gate:
    def __init__(self, rounds):
        self.left = rounds

    async def checkpoint(self):
        if self.left <= 0:
            raise leader.LeadershipLost()
        self.left -= 1


@pytest.mark.asyncio
async def test_sampler_off_writes_nothing_and_asks_nothing(monkeypatch):
    from app import main
    called = []

    async def sample_all(db):
        called.append(1)
        return {"hosts": 0, "sampled": 0, "failed": 0}

    async def no_sleep(_seconds):
        return None
    monkeypatch.setattr(ns, "sample_all", sample_all)
    monkeypatch.setattr(main.asyncio, "sleep", no_sleep)
    monkeypatch.setattr(leader, "gate", _Gate(2))
    monkeypatch.setitem(runtime_settings._cache, "naming_sampler_enabled", False)
    with pytest.raises(leader.LeadershipLost):
        await asyncio.wait_for(main._naming_sampler_loop(), 10)
    assert called == []
    monkeypatch.setattr(leader, "gate", _Gate(2))
    monkeypatch.setitem(runtime_settings._cache, "naming_sampler_enabled", True)
    with pytest.raises(leader.LeadershipLost):
        await asyncio.wait_for(main._naming_sampler_loop(), 10)
    assert called == [1, 1]                                         # on (the default): once per round


@pytest.mark.asyncio
async def test_the_loop_asks_the_leader_gate_first_runs_every_five_minutes_and_is_registered(monkeypatch):
    from app import main
    called, slept = [], []

    async def sample_all(db):
        called.append(1)
        return {"hosts": 0, "sampled": 0, "failed": 0}

    async def sleep(seconds):
        slept.append(seconds)
    monkeypatch.setattr(ns, "sample_all", sample_all)
    monkeypatch.setattr(main.asyncio, "sleep", sleep)
    monkeypatch.setattr(leader, "gate", _Gate(0))            # a standby: the gate stops the loop before any work
    with pytest.raises(leader.LeadershipLost):
        await asyncio.wait_for(main._naming_sampler_loop(), 10)
    assert called == []
    assert '"naming-sampler": _naming_sampler_loop' in inspect.getsource(main.lifespan)
    assert main._NAMING_SAMPLER_INTERVAL_SECONDS == 300
    monkeypatch.setattr(leader, "gate", _Gate(1))
    with pytest.raises(leader.LeadershipLost):
        await main._naming_sampler_loop()
    assert 300 in slept


@pytest.mark.asyncio
async def test_the_loop_does_not_stop_when_a_round_fails(monkeypatch):
    from app import main

    async def broken(db):
        raise RuntimeError("boom")

    async def no_sleep(_seconds):
        return None
    gate = _Gate(2)
    monkeypatch.setattr(ns, "sample_all", broken)
    monkeypatch.setattr(main.asyncio, "sleep", no_sleep)
    monkeypatch.setattr(leader, "gate", gate)
    with pytest.raises(leader.LeadershipLost):
        await main._naming_sampler_loop()
    assert gate.left == 0                                           # it went round again after the failure


# ── the alarm against stored samples ──────────────────────────────────────────────────────────────────────────────

async def _seed(host_id, key, used_by_age, size=100, kind="dhcp_pool"):
    """used_by_age: {minutes ago: used}."""
    async with SessionLocal() as db:
        for minutes, used in used_by_age.items():
            db.add(NamingSample(host_id=host_id, sampled_at=_now() - timedelta(minutes=minutes), kind=kind, key=key, size=size, used=used))
        await db.commit()


async def _check() -> dict:
    async with SessionLocal() as db:
        return dict(await notification_checks.check_dhcp_pool_exhausted(db))


async def _open(host_id, key):
    async with SessionLocal() as db:
        db.add(NotificationProblem(problem_type="dhcp_pool_exhausted", dedup_key=f"{host_id}:{key}|", status="open", context={}))
        await db.commit()


KEY = "kea:198.51.100.0/24"


@pytest.mark.asyncio
async def test_the_alarm_opens_after_two_samples_and_names_numbers_only(client):
    host_id = await _host(client)
    await _seed(host_id, KEY, {0: 93, 5: 91})
    problems = await _check()
    assert list(problems) == [f"{host_id}:{KEY}|"]
    context = problems[f"{host_id}:{KEY}|"]
    assert (context["used"], context["size"], context["used_percent"], context["schwelle_prozent"], context["service"]) == (93, 100, 93.0, 90, "kea")
    assert context["host_name"] == "fw-s1" and context["pool"] == KEY


@pytest.mark.asyncio
async def test_one_sample_over_the_line_does_not_open_it(client):
    host_id = await _host(client)
    await _seed(host_id, KEY, {0: 95})
    assert await _check() == {}
    await _seed(host_id, "kea:192.0.2.0/24", {0: 95, 5: 70})
    assert await _check() == {}


@pytest.mark.asyncio
async def test_an_open_alarm_stays_until_five_points_below_the_threshold(client):
    host_id = await _host(client)
    await _open(host_id, KEY)
    await _seed(host_id, KEY, {0: 86, 5: 95})
    assert list(await _check()) == [f"{host_id}:{KEY}|"]                # 86 >= 85: still open, no flapping
    async with SessionLocal() as db:
        await db.execute(delete(NamingSample))
        await db.commit()
    await _seed(host_id, KEY, {0: 84, 5: 95})
    assert await _check() == {}                                        # below 85: it closes


@pytest.mark.asyncio
async def test_the_cycle_opens_once_and_closes_with_the_hysteresis(client):
    """Through the dedup step as the notification cycle runs it: one 'opened', nothing while it stays, one 'resolved' only below threshold - 5."""
    host_id = await _host(client)

    async def cycle():
        async with SessionLocal() as db:
            current = await notification_checks.check_dhcp_pool_exhausted(db)
            opened, resolved = await notification_dedup.diff_and_update(db, "dhcp_pool_exhausted", current)
            await db.commit()
            return len(opened), len(resolved)
    await _seed(host_id, KEY, {10: 91, 9: 92})
    assert await cycle() == (1, 0)
    assert await cycle() == (0, 0)                                     # still open: no second message
    await _seed(host_id, KEY, {5: 87})                                 # a newer sample at 87: inside the hysteresis band
    assert await cycle() == (0, 0)
    await _seed(host_id, KEY, {1: 80})
    assert await cycle() == (0, 1)


@pytest.mark.asyncio
async def test_the_threshold_is_the_setting(client, monkeypatch):
    host_id = await _host(client)
    await _seed(host_id, KEY, {0: 82, 5: 81})
    assert await _check() == {}
    monkeypatch.setitem(runtime_settings._cache, "dhcp_pool_alarm_percent", 80)
    assert list(await _check()) == [f"{host_id}:{KEY}|"]


@pytest.mark.asyncio
async def test_a_silent_firewall_keeps_an_open_alarm_for_a_while_a_vanished_pool_does_not(client):
    host_id = await _host(client)
    await _open(host_id, KEY)
    await _seed(host_id, KEY, {60: 96, 65: 95})                        # nothing for an hour: the firewall is silent
    async with SessionLocal() as db:
        result = await notification_checks.check_dhcp_pool_exhausted(db)
    assert dict(result) == {} and f"{host_id}:{KEY}|" in result.preserve_prefixes      # kept as it is, not resolved
    await _seed(host_id, "kea:192.0.2.0/24", {0: 10, 5: 10})            # the firewall answers again, but without that pool
    async with SessionLocal() as db:
        result = await notification_checks.check_dhcp_pool_exhausted(db)
    assert f"{host_id}:{KEY}|" not in result.preserve_prefixes          # the pool is gone: the alarm closes
    async with SessionLocal() as db:
        await db.execute(delete(NamingSample))
        await db.commit()
    await _seed(host_id, KEY, {7 * 60: 96, 7 * 60 + 5: 95})             # nothing for hours: long past the window
    async with SessionLocal() as db:
        assert f"{host_id}:{KEY}|" not in (await notification_checks.check_dhcp_pool_exhausted(db)).preserve_prefixes


@pytest.mark.asyncio
async def test_an_uncounted_newest_sample_keeps_an_open_alarm_as_it_is(client):
    host_id = await _host(client)
    await _open(host_id, KEY)
    await _seed(host_id, KEY, {5: 95})
    async with SessionLocal() as db:
        db.add(NamingSample(host_id=host_id, sampled_at=_now(), kind="dhcp_pool", key=KEY, size=100, used=None))
        await db.commit()
        result = await notification_checks.check_dhcp_pool_exhausted(db)
    assert dict(result) == {} and f"{host_id}:{KEY}|" in result.preserve_prefixes


@pytest.mark.asyncio
async def test_a_pool_key_that_starts_another_pool_key_does_not_hold_the_other_alarm_open(client):
    """The cycle keeps a 'preserved' alarm by key PREFIX: the pool `...10-192.0.2.20` must not keep `...10-192.0.2.200` open."""
    host_id = await _host(client)
    short, long_ = "dnsmasq:lan:192.0.2.10-192.0.2.20", "dnsmasq:lan:192.0.2.10-192.0.2.200"
    assert long_.startswith(short)
    await _open(host_id, short)
    await _open(host_id, long_)
    await _seed(host_id, short, {5: 95})
    await _seed(host_id, long_, {5: 40, 1: 30})                         # the long pool is nearly empty: its alarm must close
    async with SessionLocal() as db:
        db.add(NamingSample(host_id=host_id, sampled_at=_now(), kind="dhcp_pool", key=short, size=100, used=None))       # the short one: not counted, kept
        await db.commit()
        current = await notification_checks.check_dhcp_pool_exhausted(db)
        opened, resolved = await notification_dedup.diff_and_update(db, "dhcp_pool_exhausted", current)
        await db.commit()
    assert opened == [] and [row.dedup_key for row in resolved] == [f"{host_id}:{long_}|"]


@pytest.mark.asyncio
async def test_a_switched_off_sampler_closes_everything_and_a_disabled_firewall_has_no_alarm(client, monkeypatch):
    host_id = await _host(client)
    await _seed(host_id, KEY, {0: 99, 5: 99})
    monkeypatch.setitem(runtime_settings._cache, "naming_sampler_enabled", False)
    assert await _check() == {}
    monkeypatch.setitem(runtime_settings._cache, "naming_sampler_enabled", True)
    assert len(await _check()) == 1
    async with SessionLocal() as db:
        (await db.get(OpnsenseHost, uuid.UUID(host_id))).enabled = False
        await db.commit()
    assert await _check() == {}


def test_the_alarm_is_in_the_cycle_has_a_label_in_both_languages_and_an_english_hint():
    from app.schemas.notification import ProblemType
    from app.services import notification_delivery, notification_i18n, notification_service
    assert "dhcp_pool_exhausted" in [name for name, *_ in notification_service._CHECKS]
    assert "dhcp_pool_exhausted" in ProblemType.__args__
    assert notification_delivery._LABELS["dhcp_pool_exhausted"] and notification_i18n.LABELS_EN["dhcp_pool_exhausted"]
    assert notification_checks._DHCP_POOL_HINT in notification_i18n.VALUES_EN
    problem = NotificationProblem(problem_type="dhcp_pool_exhausted", dedup_key="x", status="open", context={
        "host_name": "fw", "pool": KEY, "used": 93, "size": 100, "used_percent": 93.0, "schwelle_prozent": 90, "hinweis": notification_checks._DHCP_POOL_HINT})
    subject, body = notification_delivery.render_message(problem, "opened", "en")
    assert subject == "OPNexus: DHCP pool almost full" and "threshold_percent: 90" in body and "address pool is almost full" in body
    assert notification_delivery.render_message(problem, "opened", "de")[0] == "OPNexus: DHCP-Bereich fast voll"


# ── the metrics ───────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_metrics_only_fresh_samples_in_the_exposition_format(client, respx_mock):
    host_id = await _host(client)
    other = await _host(client, "fw-old")
    await _seed(host_id, KEY, {20: 10, 2: 30})                          # the newest of the series counts; the one 20 minutes ago does not
    await _seed(host_id, "isc:lan:192.0.2.100-192.0.2.199", {1: None})
    await _seed(host_id, "dnsmasq:lan:::1000-::2000", {1: None}, size=None)
    await _seed(host_id, "kea", {1: None}, size=None, kind="dhcp_service")
    async with SessionLocal() as db:
        db.add_all([NamingSample(host_id=host_id, sampled_at=_now() - timedelta(minutes=1), kind="dhcp_service", key="dnsmasq", value1=7),
                    NamingSample(host_id=host_id, sampled_at=_now() - timedelta(minutes=1), kind="dns", key="unbound", value1=1000, value2=250),
                    NamingSample(host_id=other, sampled_at=_now() - timedelta(minutes=30), kind="dns", key="unbound", value1=5, value2=1)])
        await db.commit()
    before = len(respx_mock.calls)
    text = (await client.get("/api/metrics")).text
    assert len(respx_mock.calls) == before                              # database only
    values = _parse(text)                                               # every line is valid exposition text
    pool = '{host="fw-s1",service="kea",pool="kea:198.51.100.0/24"}'
    assert values["opnexus_host_dhcp_pool_size" + pool] == 100
    assert values["opnexus_host_dhcp_pool_used" + pool] == 30
    assert values["opnexus_host_dhcp_pool_used_ratio" + pool] == 0.3
    assert values['opnexus_host_dhcp_leases_active{host="fw-s1",service="dnsmasq"}'] == 7
    assert values['opnexus_host_dns_queries{host="fw-s1"}'] == 1000
    assert values['opnexus_host_dns_cache_hit_ratio{host="fw-s1"}'] == 0.25
    assert not any('host="fw-old"' in line and "dns_" in line for line in text.splitlines())    # 30 minutes old: no number
    # a pool that was not counted and one that cannot be measured give no value, only what is known
    assert 'opnexus_host_dhcp_pool_size{host="fw-s1",service="isc",pool="isc:lan:192.0.2.100-192.0.2.199"}' in values
    assert not any("dhcp_pool_used" in key and "isc:lan" in key for key in values)
    assert not any("dhcp_pool_size" in key and "::1000" in key for key in values)
    assert not any("leases_active" in key and 'service="kea"' in key for key in values)       # the Kea row had no number
    for family in ("size", "used", "used_ratio"):
        assert f"# TYPE opnexus_host_dhcp_pool_{family} gauge" in text


@pytest.mark.asyncio
async def test_metrics_without_any_sample_are_still_valid(client):
    await _host(client)
    values = _parse((await client.get("/api/metrics")).text)
    assert not any(key.startswith("opnexus_host_dhcp") or key.startswith("opnexus_host_dns") for key in values)


# ── the usage routes ──────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_dhcp_usage_route_gives_last_sample_and_a_24_hour_history_in_15_minute_steps(client):
    host_id = await _host(client)
    now = _now()
    aligned = datetime.fromtimestamp(int(now.timestamp() // 900) * 900, tz=timezone.utc)      # the start of a 15-minute bucket
    async with SessionLocal() as db:
        for at, used in ((aligned - timedelta(hours=3), 10), (aligned - timedelta(hours=3) + timedelta(minutes=5), 20), (now - timedelta(minutes=10), 50), (now - timedelta(minutes=2), 95)):
            db.add(NamingSample(host_id=host_id, sampled_at=at, kind="dhcp_pool", key=KEY, size=100, used=used))
        db.add(NamingSample(host_id=host_id, sampled_at=now - timedelta(minutes=2), kind="dhcp_service", key="kea", value1=96))
        db.add(NamingSample(host_id=host_id, sampled_at=now - timedelta(hours=30), kind="dhcp_pool", key="kea:192.0.2.0/24", size=10, used=1))   # older than a day
        db.add(NamingSample(host_id=host_id, sampled_at=now - timedelta(hours=30), kind="dhcp_pool", key=KEY, size=100, used=5))                 # so is this point
        db.add(NamingSample(host_id=host_id, sampled_at=now - timedelta(minutes=25), kind="dhcp_pool", key="kea:203.0.113.0/24", size=10, used=1))   # not in the newest round
        db.add(NamingSample(host_id=host_id, sampled_at=now - timedelta(minutes=2), kind="dhcp_pool", key="isc:lan:192.0.2.100-192.0.2.199", size=100, used=None))
        await db.commit()
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/usage")).json()
    assert body["sampler_enabled"] is True and body["threshold_percent"] == 90 and body["fresh"] is True
    assert body["leases_active"] == {"kea": 96}
    pools = {p["key"]: p for p in body["pools"]}
    assert set(pools) == {KEY, "isc:lan:192.0.2.100-192.0.2.199"}          # a pool that was not in the newest round (gone from the configuration) is not listed
    kea = pools[KEY]
    assert (kea["service"], kea["size"], kea["used"], kea["percent"], kea["over_threshold"]) == ("kea", 100, 95, 95.0, True)
    assert kea["history"][0]["used"] == 20                                 # the two samples of the first bucket give the newer one
    assert 2 <= len(kea["history"]) <= 3 and kea["history"][-1]["used"] == 95
    isc = pools["isc:lan:192.0.2.100-192.0.2.199"]
    assert isc["used"] is None and isc["percent"] is None and isc["over_threshold"] is False
    assert not any(marker in str(body) for marker in (MARK_MAC, MARK_NAME))


@pytest.mark.asyncio
async def test_the_dhcp_usage_route_without_samples_and_for_an_unknown_firewall(client):
    host_id = await _host(client)
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/usage")).json()
    assert body["pools"] == [] and body["sampled_at"] is None and body["fresh"] is False
    assert (await client.get(f"/api/hosts/{uuid.uuid4()}/dhcp/usage")).status_code == 404
    assert (await client.get(f"/api/hosts/{uuid.uuid4()}/dns/usage")).status_code == 404


@pytest.mark.asyncio
async def test_old_numbers_are_marked_as_not_fresh_and_the_setting_shows(client, monkeypatch):
    host_id = await _host(client)
    await _seed(host_id, KEY, {30: 40})
    monkeypatch.setitem(runtime_settings._cache, "naming_sampler_enabled", False)
    monkeypatch.setitem(runtime_settings._cache, "dhcp_pool_alarm_percent", 70)
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/usage")).json()
    assert (body["fresh"], body["sampler_enabled"], body["threshold_percent"]) == (False, False, 70)
    assert len(body["pools"]) == 1


def test_a_dns_series_is_the_difference_of_neighbouring_buckets_and_a_restart_has_no_number():
    base = _now().replace(minute=0, second=0, microsecond=0) - timedelta(hours=3)

    def row(minutes, queries, hits):
        return NamingSample(host_id=uuid.uuid4(), sampled_at=base + timedelta(minutes=minutes), kind="dns", key="unbound", value1=queries, value2=hits)
    points = ns.dns_series([row(0, 1000, 500), row(16, 1100, 550), row(31, 1300, 650), row(46, 50, 10), row(61, 150, 60)])
    assert [p.queries for p in points] == [None, 100, 200, None, 100]     # the first has nothing before it; the restart (counter fell) has no number
    assert [p.hit_ratio for p in points] == [None, 0.5, 0.5, None, 0.5]
    assert points[0].at < points[1].at
    gap = ns.dns_series([row(0, 1000, 500), row(46, 1300, 650)])              # two buckets are missing: 300 queries over three buckets are 100 per 15 minutes
    assert [p.queries for p in gap] == [None, 100] and gap[1].hit_ratio == 0.5


@pytest.mark.asyncio
async def test_the_dns_usage_route(client):
    host_id = await _host(client)
    base = _now().replace(second=0, microsecond=0)
    async with SessionLocal() as db:
        for minutes, queries, hits in ((50, 1000, 500), (35, 1100, 560), (20, 1250, 650), (3, 1400, 800)):
            db.add(NamingSample(host_id=host_id, sampled_at=base - timedelta(minutes=minutes), kind="dns", key="unbound", value1=queries, value2=hits))
        await db.commit()
    body = (await client.get(f"/api/hosts/{host_id}/dns/usage")).json()
    assert body["queries_total"] == 1400 and body["cache_hits_total"] == 800 and body["hit_ratio"] == 0.5714 and body["fresh"] is True
    assert body["points"] and all(set(p) == {"at", "queries", "hit_ratio"} for p in body["points"])
    empty = (await client.get(f"/api/hosts/{await _host(client, 'fw-empty')}/dns/usage")).json()
    assert empty["points"] == [] and empty["sampled_at"] is None and empty["queries_total"] is None


@pytest.mark.asyncio
async def test_both_usage_routes_need_a_login_and_a_read_token_may_read_them(client, anon_client):
    host_id = await _host(client)
    for i, path in enumerate((f"/api/hosts/{host_id}/dhcp/usage", f"/api/hosts/{host_id}/dns/usage")):
        assert (await anon_client.get(path)).status_code == 401
        created = await _make(client, "read", name=f"usage-{i}")
        async with _bearer(created["token"]) as api:
            assert (await api.get(path)).status_code == 200


# ── the setting ───────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_setting_is_on_by_default_a_switch_and_has_bounds(client):
    items = {i["key"]: i for i in (await client.get("/api/settings/system")).json()["settings"]}
    switch, alarm = items["naming_sampler_enabled"], items["dhcp_pool_alarm_percent"]
    assert (switch["group"], switch["kind"], switch["value"], switch["default"], switch["source"]) == ("monitoring", "bool", True, True, "default")
    assert (alarm["group"], alarm["kind"], alarm["value"], alarm["min"], alarm["max"], alarm["unit"]) == ("monitoring", "int", 90, 50, 99, "percent")
    assert runtime_settings.value("naming_sampler_enabled") is True and runtime_settings.value("dhcp_pool_alarm_percent") == 90


@pytest.mark.asyncio
@pytest.mark.parametrize("values", [{"naming_sampler_enabled": "false"}, {"naming_sampler_enabled": 0}, {"naming_sampler_enabled": 1},
                                    {"dhcp_pool_alarm_percent": 49}, {"dhcp_pool_alarm_percent": 100}, {"dhcp_pool_alarm_percent": True},
                                    {"dhcp_pool_alarm_percent": 90.5}])
async def test_a_wrong_value_is_refused_and_nothing_is_saved(client, values):
    resp = await client.put("/api/settings/system", json={"values": {"login_window_seconds": 600, **values}})
    assert resp.status_code == 422, resp.text
    assert runtime_settings.value("login_window_seconds") != 600 and runtime_settings.value("naming_sampler_enabled") is True


@pytest.mark.asyncio
async def test_saving_the_switch_changes_what_the_code_reads_the_version_and_the_audit(client):
    before = (await client.get("/api/settings/system")).json()["version"]
    resp = await client.put("/api/settings/system", json={"values": {"naming_sampler_enabled": False, "dhcp_pool_alarm_percent": 75}, "expected_version": before})
    assert resp.status_code == 200, resp.text
    assert runtime_settings.value("naming_sampler_enabled") is False and runtime_settings.value("dhcp_pool_alarm_percent") == 75
    assert resp.json()["version"] != before                                # R23: the fingerprint follows the values
    stale = await client.put("/api/settings/system", json={"values": {"naming_sampler_enabled": True}, "expected_version": before})
    assert stale.status_code == 409                                        # somebody saved in between: the old form is refused
    reset = await client.put("/api/settings/system", json={"values": {"naming_sampler_enabled": None}, "expected_version": resp.json()["version"]})
    assert reset.status_code == 200 and runtime_settings.value("naming_sampler_enabled") is True
    async with SessionLocal() as db:
        changes = [e.details["changes"] for e in (await db.scalars(select(AuditEvent).where(AuditEvent.action == "system_settings"))).all()]
    assert {"naming_sampler_enabled": {"old": True, "new": False}, "dhcp_pool_alarm_percent": {"old": 90, "new": 75}} in changes


def test_a_cache_copy_has_the_shape_the_sampler_reads():
    """The fields the sampler takes from the DHCP cache exist in P2-07's model (a rename there must fail here, not at 3 a.m. in the loop)."""
    copy = HostDhcpCopy(host_id="h", host_name="n", fetched_at=_now(), data=_world())
    assert [p.service for p in ns.pools_of(copy.data)] == ["kea", "dnsmasq", "isc"]
    assert {"kea_subnets", "dnsmasq_ranges", "isc", "services"} <= set(HostDhcpData.model_fields)


# ── live step L-A2: what the sampler counts for ISC (B-2) and which pool a metric shows after a range change (B-9) ──────────────────────────────

def test_isc_static_assignments_are_not_counted_as_leases_but_a_real_lease_inside_the_pool_is():
    import ipaddress
    from app.services.dhcp_leases import normalise
    from tests.opnsense_fixtures import load
    now = datetime(2026, 12, 10, 20, 0, tzinfo=timezone.utc)
    num = lambda address: int(ipaddress.ip_address(address))      # noqa: E731
    leases = normalise("isc", load("isc_leases_search_live")["rows"])              # 3 rows: two assignments (.20/.21) and the one real lease .100
    assert len(leases) == 3
    counted = ns.active_addresses(leases, now)["isc"]
    assert counted == {num("198.18.30.100")}                                  # live: leases_active{isc} was 3 for ONE lease
    pool = ns.Pool("isc", "isc:opt1:198.18.30.100-198.18.30.150", ((num("198.18.30.100"), num("198.18.30.150")),))
    assert ns.count_used(pool, counted) == 1
    # an assignment INSIDE the pool (the live pool used 1 only because of such a row) does not make the address "used"
    inside = [{**r, "address": "198.18.30.120"} if r["type"] == "static" and r["address"] == "198.18.30.20" else r for r in load("isc_leases_search_live")["rows"]]
    assert ns.count_used(pool, ns.active_addresses(normalise("isc", inside), now)["isc"]) == 1


def test_only_the_newest_round_of_a_firewall_counts_for_pools_and_services():
    host, other = uuid.uuid4(), uuid.uuid4()
    old, new = _now() - timedelta(minutes=5), _now()

    def row(host_id, at, kind, key):
        return NamingSample(host_id=host_id, sampled_at=at, kind=kind, key=key, size=10, used=1, value1=1)
    rows = [row(host, old, "dhcp_pool", "isc:opt1:a-b"), row(host, new, "dhcp_pool", "isc:opt1:a-c"), row(host, new, "dhcp_service", "isc"), row(host, old, "dhcp_service", "kea"),
            row(host, old, "dns", "unbound"), row(other, old, "dhcp_pool", "kea:x")]
    kept = {(r.host_id, r.kind, r.key) for r in ns.newest_round(rows)}
    assert kept == {(host, "dhcp_pool", "isc:opt1:a-c"), (host, "dhcp_service", "isc"), (host, "dns", "unbound"), (other, "dhcp_pool", "kea:x")}
    close = [row(host, new - timedelta(seconds=30), "dhcp_pool", "p1"), row(host, new, "dhcp_pool", "p2")]
    assert len(ns.newest_round(close)) == 2                                 # a few seconds apart is still one round


@pytest.mark.asyncio
async def test_metrics_do_not_show_the_old_and_the_new_pool_after_a_range_change(client, respx_mock):
    """Live (B-9): after the ISC range changed, `/api/metrics` exported the old and the new pool for 15 minutes."""
    host_id = await _host(client)
    old, new = "isc:opt1:198.18.30.100-198.18.30.150", "isc:opt1:198.18.30.100-198.18.30.101"
    await _seed(host_id, old, {10: 1})
    await _seed(host_id, "isc", {10: None}, size=None, kind="dhcp_service")
    await _seed(host_id, new, {0: 1}, size=2)
    values = _parse((await client.get("/api/metrics")).text)
    sizes = {key: v for key, v in values.items() if key.startswith("opnexus_host_dhcp_pool_size")}
    assert len(sizes) == 1 and next(iter(sizes)).endswith(f'pool="{new}"}}') and next(iter(sizes.values())) == 2
    assert not any(old in key for key in values)
    # the page of the pool use shows the new pool only as well
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/usage")).json()
    assert [p["key"] for p in body["pools"]] == [new]
