"""Name and address sampler (1.44 Phase 2, P2-08): how full the DHCP pools are and how much Unbound answers, as numbers over time.

What it measures, every five minutes, firewall after firewall (never in parallel), only on the leader (main.py `_naming_sampler_loop`, gate
`naming-sampler`), only for enabled firewalls and only while the setting `naming_sampler_enabled` is on:

* **DHCP pool use** (`kind = dhcp_pool`). The pools come from the DHCP cache of P2-07 (`dhcp_inventory`, area `dhcp`): Kea pools per subnet, the IPv4
  ranges of dnsmasq, the range of an ISC interface (from the newest local backup, so a firewall is never asked for a config.xml here). `size` is
  the number of addresses in the pool, `used` the number of ACTIVE leases whose address lies inside it. A reservation outside the pool does not
  count; a lease that has ended does not count. A dnsmasq range that is no IPv4 range (IPv6, or built from an interface) is written with
  `size = None`: it is shown as "not measurable", not guessed.
* **Leases per service** (`kind = dhcp_service`, `value1`): all active leases of the service, inside a pool or not.
* **Unbound sums** (`kind = dns`, `value1` queries, `value2` cache hits since Unbound started): the three sums `dns_diagnostics.parse_stats` already
  keeps; nothing per client.

**Privacy: only numbers reach the database.** The lease table is read through `dhcp_leases.leases` (the same whitelisted, bounded read the lease page
uses), reduced to a set of address numbers, counted and dropped in the same function. No MAC address, no host name, no address of a client is written to
a row, a log line or an error (test_sampler_stores_no_lease_field). Nothing is written to a firewall.

**Load.** One firewall at a time; per firewall one Unbound statistics call and one lease search per active service that has a pool (at most three);
every service is read ON ITS OWN, capped at `dhcp_leases.MAX_ROWS` (2000) rows: when ONE service holds more, only ITS pools are written with
`used = None` ("not counted") instead of a number that is too low; the others (Kea 1500 and dnsmasq 600) are still counted. The Unbound call and the
lease reads do not depend on each other: whatever goes wrong with the statistics (a 5xx, a timeout, 403) only leaves the Unbound row out. Each firewall
has a time budget (`HOST_BUDGET_SECONDS`). Old rows go with the retention of the resource samples (`prune_old_samples`).

The alarm `dhcp_pool_exhausted` (notification_checks.check_dhcp_pool_exhausted) and the metrics (metrics_service) read these rows only.
UNCHECKED: the live behaviour against real DHCP services (the plan's live step L-A, test-fw-3): the lease rows of ISC (whether ended leases appear) and
the pool format of Kea are taken from the source and the fixtures; ISC `pool` sections beyond the first range are not in the cache (see below).
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app import runtime_settings
from app.models.host import OpnsenseHost
from app.models.naming_sample import NamingSample
from app.schemas.dhcp import DhcpServices, HostDhcpData, NetLease
from app.schemas.naming import DhcpUsage, DnsUsage, DnsUsagePoint, PoolUsage, PoolUsagePoint
from app.services import address_index, dhcp_inventory, dhcp_leases, dns_diagnostics, opnsense_client
from app.services.opnsense_client import OpnsenseAPIError
from app.services.text_clean import text_clean

logger = logging.getLogger("opnexus.naming_sampler")

KIND_POOL, KIND_SERVICE, KIND_DNS = "dhcp_pool", "dhcp_service", "dns"
SERVICES = ("kea", "dnsmasq", "isc")
HOST_BUDGET_SECONDS = 90
ROUND_TOLERANCE = timedelta(seconds=120)      # the rows of one round carry the same time; rounds are 5 minutes apart: what is further behind the newest one is an older round
FRESH = timedelta(minutes=15)                 # a sample older than this is not "current": no metric, "stale" in the page
BUCKET_SECONDS = 15 * 60
HISTORY = timedelta(hours=24)
HYSTERESIS_POINTS = 5                         # the alarm closes this many percentage points below the threshold
KEY_LIMIT = 128
MAX_POOL_SIZE = 2**31 - 1                     # the column `size` is a 32-bit integer; one absurd range (0.0.0.0-255.255.255.255) must not fail the round


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ── pools from the cache (pure) ────────────────────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Pool:
    service: str                              # kea | dnsmasq | isc
    key: str
    spans: tuple[tuple[int, int], ...]        # merged IPv4 address ranges (inclusive); empty = not measurable

    @property
    def size(self) -> int | None:
        return min(sum(high - low + 1 for low, high in self.spans), MAX_POOL_SIZE) if self.spans else None


def _key(*parts: str) -> str:
    return text_clean(":".join(parts), KEY_LIMIT)


def _serving(services: DhcpServices | None, name: str) -> bool:
    """The service is installed and not switched off. A service whose state is unknown is not measured."""
    state = getattr(services, name, None) if services is not None else None
    return state is not None and state.installed is True and state.enabled is not False


def _ipv4_span(first: str, last: str) -> tuple[int, int] | None:
    low, high = address_index.ip_of(first), address_index.ip_of(last)
    if low is None or high is None or low.version != 4 or high.version != 4 or int(low) > int(high):
        return None
    return int(low), int(high)


def pools_of(data: HostDhcpData) -> list[Pool]:
    """The pools of one firewall from its DHCP cache. Kea: one pool per subnet (its pools together, overlaps counted once); dnsmasq: one per range;
    ISC: the range of every enabled interface (UNCHECKED: further `pool` sections of ISC are not in the cache, so only the first range is measured)."""
    out: list[Pool] = []
    if _serving(data.services, "kea"):
        for subnet in data.kea_subnets:
            try:
                net = ipaddress.ip_network(subnet.subnet.strip(), strict=False)
            except ValueError:
                continue
            if net.version != 4:
                continue
            first, last = int(net.network_address), int(net.broadcast_address)
            # a pool outside its own subnet is a configuration error: only the part inside the subnet is measured
            spans = address_index.merged([(max(low, first), min(high, last)) for low, high in address_index.parse_pools(subnet.pools) if high >= first and low <= last])
            if spans:
                out.append(Pool("kea", _key("kea", subnet.subnet.strip()), tuple(spans)))
    if _serving(data.services, "dnsmasq"):
        for rng in data.dnsmasq_ranges:
            if not rng.start_addr and not rng.end_addr:
                continue
            span = _ipv4_span(rng.start_addr, rng.end_addr)
            out.append(Pool("dnsmasq", _key("dnsmasq", rng.interface, f"{rng.start_addr}-{rng.end_addr}"), (span,) if span else ()))
    if _serving(data.services, "isc"):
        for iface in data.isc:
            span = _ipv4_span(iface.range_from, iface.range_to) if iface.enabled else None
            if span:
                out.append(Pool("isc", _key("isc", iface.if_, f"{iface.range_from}-{iface.range_to}"), (span,)))
    return out


def count_used(pool: Pool, addresses: set[int]) -> int:
    """Active leases inside the pool: addresses that lie in one of its ranges (both ends belong to it)."""
    return sum(1 for address in addresses if any(low <= address <= high for low, high in pool.spans))


def active_addresses(leases: list[NetLease], now: datetime) -> dict[str, set[int]]:
    """Service -> IPv4 addresses of its active leases. A lease whose end has passed is not active, nor is a row that only shows a configured ISC assignment; an address is counted once per service."""
    out: dict[str, set[int]] = {name: set() for name in SERVICES}
    for lease in leases:
        if not lease.held or (lease.expires_at is not None and lease.expires_at <= now):      # a static assignment of the ISC configuration holds no lease
            continue
        ip = address_index.ip_of(lease.address)
        if ip is not None and ip.version == 4 and lease.backend in out:
            out[lease.backend].add(int(ip))
    return out


# ── the alarm (pure) ───────────────────────────────────────────────────────────────────────────────────────────────

def _full(row: NamingSample, percent: int) -> bool | None:
    """True when the pool of this sample is at least `percent` full, False when it is not, None when it cannot be told (not measured)."""
    if row.size is None or row.used is None or row.size <= 0:
        return None
    return row.used * 100 >= percent * row.size


def pool_verdict(rows: list[NamingSample], threshold: int, was_open: bool) -> bool | None:
    """The alarm state of one pool from its samples, NEWEST FIRST. Opens when the last TWO samples are both at or above `threshold` percent; once open
    it stays open until the newest sample is below `threshold - 5` (hysteresis: a pool that hovers around the line does not flap). None = cannot be
    told (the newest sample was not counted): an open alarm stays as it is, a closed one stays closed."""
    if not rows:
        return None
    if was_open:
        return _full(rows[0], threshold - HYSTERESIS_POINTS)
    if len(rows) < 2:
        return None
    first, second = _full(rows[0], threshold), _full(rows[1], threshold)
    if first is None or second is None:
        return None
    return first and second


async def recent_pool_samples(db: AsyncSession, since: datetime) -> list[NamingSample]:
    return list((await db.scalars(select(NamingSample).where(NamingSample.kind == KIND_POOL, NamingSample.sampled_at >= since)
                                  .order_by(NamingSample.sampled_at.desc()))).all())


# ── sampling ────────────────────────────────────────────────────────────────────────────────────────────────────────

async def _unbound_row(host: OpnsenseHost, at: datetime) -> NamingSample | None:
    """The Unbound sums as a sample, or None. Any error of this one call (403, a 5xx, a timeout) or Unbound being off just leaves the row out: the DHCP
    part of the round does not depend on it."""
    try:
        stats = dns_diagnostics.parse_stats(host, await opnsense_client.unbound_stats(host))
    except OpnsenseAPIError:
        return None
    if not stats.available or stats.queries is None or stats.cache_hits is None:
        return None
    return NamingSample(host_id=host.id, sampled_at=at, kind=KIND_DNS, key="unbound", value1=stats.queries, value2=stats.cache_hits)


async def _count_leases(host: OpnsenseHost, services: DhcpServices, pools: list[Pool], now: datetime) -> tuple[dict[str, set[int]], set[str], set[str]]:
    """(addresses per service, services that answered, services whose list was cut at the limit). Every service that has a pool is read on its own, so
    that a long list of one service spoils only its own pools. The rows are reduced to address numbers here and dropped; nothing of them leaves."""
    wanted = sorted({pool.service for pool in pools})
    addresses: dict[str, set[int]] = {name: set() for name in SERVICES}
    answered: set[str] = set()
    truncated: set[str] = set()

    async def one(name: str) -> None:
        only = services.model_copy(deep=True)
        for other in SERVICES:
            if other != name:
                getattr(only, other).installed = False
        listed = await dhcp_leases.leases(host, only)
        if name in listed.unavailable:
            return
        answered.add(name)
        if listed.stats.get("truncated"):
            truncated.add(name)
        addresses[name] = active_addresses(listed.rows, now)[name]
        del listed
    await asyncio.gather(*(one(name) for name in wanted))
    return addresses, answered, truncated


async def sample_host(db: AsyncSession, host: OpnsenseHost, row, at: datetime | None = None) -> int:
    """One round for one firewall; `row` is its DHCP cache row (None = never read). Returns the number of rows added (committed)."""
    at = at or _now()
    added: list[NamingSample] = []
    dns_row = await _unbound_row(host, at)
    if dns_row is not None:
        added.append(dns_row)
    copy = dhcp_inventory.copy_of(host, row)
    pools = pools_of(copy.data) if copy.fetched_at is not None and copy.data.services is not None else []
    measurable = [pool for pool in pools if pool.spans]
    if measurable:
        addresses, answered, truncated = await _count_leases(host, copy.data.services, measurable, at)
        for service in SERVICES:
            if service in answered and service not in truncated:
                added.append(NamingSample(host_id=host.id, sampled_at=at, kind=KIND_SERVICE, key=service, value1=len(addresses[service])))
    else:
        addresses, answered, truncated = {}, set(), set()
    for pool in pools:
        counted = bool(pool.spans) and pool.service in answered and pool.service not in truncated
        used = min(count_used(pool, addresses[pool.service]), pool.size) if counted else None
        added.append(NamingSample(host_id=host.id, sampled_at=at, kind=KIND_POOL, key=pool.key, size=pool.size, used=used))
    db.add_all(added)
    await db.commit()
    return len(added)


async def sample_all(db: AsyncSession) -> dict:
    """The leader job: every enabled firewall, one after the other, each within its budget. An error of one firewall (named by its class only: the text
    of an error might quote what the firewall sent) never stops the others. The firewalls and their DHCP cache rows are loaded ONCE for the round and
    taken out of the session, so that neither a commit nor the rollback after an error touches them."""
    pairs = await dhcp_inventory.cached_rows(db)                         # enabled firewalls with their stored DHCP copy; the database only
    db.expunge_all()
    done = failed = 0
    for host, row in pairs:
        try:
            await asyncio.wait_for(sample_host(db, host, row), HOST_BUDGET_SECONDS)
            done += 1
        except Exception as exc:
            failed += 1
            logger.warning("Name sampler for %s failed (%s)", host.name, type(exc).__name__)
            await db.rollback()
    return {"hosts": len(pairs), "sampled": done, "failed": failed}


async def prune_old_samples(db: AsyncSession, retention_days: int) -> int:
    result = await db.execute(delete(NamingSample).where(NamingSample.sampled_at < _now() - timedelta(days=retention_days)))
    await db.commit()
    return result.rowcount or 0


# ── reading (metrics, the two usage routes) ────────────────────────────────────────────────────────────────────────

def latest_per_key(rows: list[NamingSample]) -> dict[tuple, NamingSample]:
    """(host id, kind, key) -> its newest sample, from rows in any order."""
    out: dict[tuple, NamingSample] = {}
    for row in rows:
        k = (row.host_id, row.kind, row.key)
        if k not in out or row.sampled_at > out[k].sampled_at:
            out[k] = row
    return out


def newest_round(rows: list[NamingSample]) -> list[NamingSample]:
    """The rows of the DHCP pools and services that belong to the NEWEST round of their firewall (one round writes all its rows with the same time, a round
    is more than `ROUND_TOLERANCE` after the one before); rows of other kinds pass. A pool that was changed (another range) or switched off is a new key: its old samples must not be shown next to the new one
    until they get old (live 1.44 L-A2, B-9: the old and the new pool were exported side by side for 15 minutes)."""
    newest: dict = {}
    for row in rows:
        if row.kind in (KIND_POOL, KIND_SERVICE) and (row.host_id not in newest or row.sampled_at > newest[row.host_id]):
            newest[row.host_id] = row.sampled_at
    return [row for row in rows if row.kind not in (KIND_POOL, KIND_SERVICE) or newest[row.host_id] - row.sampled_at <= ROUND_TOLERANCE]


async def current_samples(db: AsyncSession, now: datetime | None = None) -> dict[tuple, NamingSample]:
    """The newest sample of every pool, service and DNS counter that is not older than `FRESH`; pools and services only from the newest round of a firewall."""
    cutoff = (now or _now()) - FRESH
    rows = list((await db.scalars(select(NamingSample).where(NamingSample.sampled_at >= cutoff))).all())
    return latest_per_key(newest_round(rows))


def bucketed(rows: list[NamingSample]) -> list[NamingSample]:
    """Rows of one series in time order, reduced to the newest of every 15-minute bucket."""
    last: dict[int, NamingSample] = {}
    for row in sorted(rows, key=lambda r: r.sampled_at):
        last[int(row.sampled_at.timestamp() // BUCKET_SECONDS)] = row
    return [last[b] for b in sorted(last)]


def _bucket_start(row: NamingSample) -> datetime:
    return datetime.fromtimestamp(int(row.sampled_at.timestamp() // BUCKET_SECONDS) * BUCKET_SECONDS, tz=timezone.utc)


def _percent(size: int | None, used: int | None) -> float | None:
    return round(used * 100 / size, 1) if size and used is not None else None


async def dhcp_usage(db: AsyncSession, host_id) -> DhcpUsage:
    now = _now()
    threshold = int(runtime_settings.value("dhcp_pool_alarm_percent"))
    out = DhcpUsage(host_id=str(host_id), sampler_enabled=bool(runtime_settings.value("naming_sampler_enabled")), threshold_percent=threshold)
    rows = list((await db.scalars(select(NamingSample).where(
        NamingSample.host_id == host_id, NamingSample.kind.in_((KIND_POOL, KIND_SERVICE)), NamingSample.sampled_at >= now - HISTORY)
        .order_by(NamingSample.sampled_at))).all())
    pool_rows = [r for r in rows if r.kind == KIND_POOL]
    if not pool_rows and not rows:
        return out
    newest = max(r.sampled_at for r in rows)
    out.sampled_at, out.fresh = newest, now - newest <= FRESH
    latest = latest_per_key(rows)
    for (_, kind, key), row in sorted(latest.items(), key=lambda item: item[0][2]):
        if newest - row.sampled_at > ROUND_TOLERANCE:
            continue                                 # not in the newest round: the pool or service is gone from the configuration (or its range was changed)
        if kind == KIND_SERVICE:
            out.leases_active[key] = int(row.value1 or 0)
            continue
        history = [PoolUsagePoint(at=_bucket_start(r), used=r.used, size=r.size) for r in bucketed([p for p in pool_rows if p.key == key])]
        percent = _percent(row.size, row.used)
        out.pools.append(PoolUsage(service=key.split(":", 1)[0], key=key, size=row.size, used=row.used, percent=percent, sampled_at=row.sampled_at,
                                   over_threshold=_full(row, threshold) is True, history=history))
    return out


def _bucket_index(row: NamingSample) -> int:
    return int(row.sampled_at.timestamp() // BUCKET_SECONDS)


def dns_series(rows: list[NamingSample]) -> list[DnsUsagePoint]:
    """Counters since the start of Unbound -> what happened per 15 minutes: the difference of the counters of two neighbouring buckets. When buckets are
    missing in between (the sampler was off, a firewall did not answer), the difference spans several buckets: it is spread evenly, so that the point is
    still "queries per 15 minutes" and not the sum of the gap. After a restart of Unbound a counter is smaller than before: that bucket has no number
    (None) instead of a negative one."""
    points: list[DnsUsagePoint] = []
    previous: NamingSample | None = None
    for row in bucketed(rows):
        queries = hit_ratio = None
        if previous is not None and row.value1 is not None and previous.value1 is not None and row.value1 >= previous.value1:
            buckets = max(1, _bucket_index(row) - _bucket_index(previous))
            queries = round((row.value1 - previous.value1) / buckets)
            if queries > 0 and row.value2 is not None and previous.value2 is not None and row.value2 >= previous.value2:
                hit_ratio = round(min(1.0, (row.value2 - previous.value2) / (row.value1 - previous.value1)), 4)
        points.append(DnsUsagePoint(at=_bucket_start(row), queries=queries, hit_ratio=hit_ratio))
        previous = row
    return points


async def dns_usage(db: AsyncSession, host_id) -> DnsUsage:
    now = _now()
    out = DnsUsage(host_id=str(host_id), sampler_enabled=bool(runtime_settings.value("naming_sampler_enabled")))
    rows = list((await db.scalars(select(NamingSample).where(
        NamingSample.host_id == host_id, NamingSample.kind == KIND_DNS, NamingSample.sampled_at >= now - HISTORY)
        .order_by(NamingSample.sampled_at))).all())
    if not rows:
        return out
    newest = rows[-1]
    out.sampled_at, out.fresh = newest.sampled_at, now - newest.sampled_at <= FRESH
    out.queries_total, out.cache_hits_total = newest.value1, newest.value2
    out.hit_ratio = round(min(1.0, newest.value2 / newest.value1), 4) if newest.value1 and newest.value2 is not None else None
    out.points = dns_series(rows)
    return out
