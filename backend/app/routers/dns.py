"""DNS (Unbound) routes of the 1.44 strand (R30). WP-00 only creates the router; the routes arrive with WP-12a, WP-17, WP-19.

Paths live under /api/hosts/{host_id}/dns/... and /api/dns/... (plan 1.44, B2). Every route needs a row in route_permissions.py,
section `# ── dns`. Writes go through POST /api/hosts/{host_id}/network/changes, not through this router (B3).
"""
import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app import permissions
from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.routers.hosts import _upstream_error
from app.schemas.dns import (
    DnsBlocklistTest, DnsBlocklistTestRequest, DnsConsistency, DnsFleetRow, DnsLocalData, DnsRecordRow, DnsResolveRequest, DnsResolveResponse, DnsStats,
    DnsUpstreams, HostDns,
)
from app.schemas.dns_core import CoreProbe, DnsCoreUsage
from app.services import dns_blocklist_catalog, dns_consistency, dns_core_guard, dns_core_probe, dns_diagnostics, dns_e8_service, dns_inventory
from app.services.dhcp_leases import account_key, claim
from app.services.opnsense_client import OpnsenseAPIError

router = APIRouter(tags=["dns"])


# ── DNS inventory (WP-12a) ───────────────────────────────────────────────────────────────────────────────────────
# Read only. `refresh` is a POST that only reads (flag `r` in route_permissions.py, B4): it makes OPNexus read the firewall again, throttled to
# once a minute per firewall, and changes nothing on it.
async def _host_or_404(db: AsyncSession, host_id: uuid.UUID) -> OpnsenseHost:
    host = await db.get(OpnsenseHost, host_id)
    if not host:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    return host


async def _live_host(db: AsyncSession, host_id: uuid.UUID) -> OpnsenseHost:
    """The firewall for a route that asks it live (Q7-15): one that is switched off in OPNexus is not asked, 409 `HOST_IST_DEAKTIVIERT`, before any call."""
    host = await _host_or_404(db, host_id)
    if not host.enabled:
        raise api_error(409, ErrorCode.HOST_IST_DEAKTIVIERT)
    return host


@router.get("/hosts/{host_id}/dns", response_model=HostDns)
async def host_dns(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """The Unbound inventory of one firewall from the cache (read live once when there is none). A failed read is reported in `error`.
    A firewall that is switched off still shows its stored copy; without one it is not asked (409 `HOST_IST_DEAKTIVIERT`)."""
    host = await _host_or_404(db, host_id)
    if not host.enabled and not await dns_inventory.has_copy(db, host):
        raise api_error(409, ErrorCode.HOST_IST_DEAKTIVIERT)
    return await dns_inventory.get(db, host)


@router.post("/hosts/{host_id}/dns/refresh", response_model=HostDns)
async def refresh_host_dns(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Read the firewall again (a read, not a change). Within 60 seconds of the last read or attempt the stored copy comes back, no error."""
    return await dns_inventory.refresh_host(db, await _live_host(db, host_id))


@router.get("/dns/fleet", response_model=list[DnsFleetRow])
async def dns_fleet(db: AsyncSession = Depends(get_db)):
    """One row per enabled firewall from the cache: counts of what its Unbound holds."""
    return await dns_inventory.fleet(db)


@router.get("/dns/blocklist-catalog", response_model=list[dns_blocklist_catalog.BlocklistCatalogEntry])
async def dns_blocklist_catalog_list():
    """The catalog of well known blocklists (B-7): addresses with description and license, fixed in the code. A help to pick an address for a policy;
    it holds no list content, asks no firewall and is not part of the configuration. The chosen addresses are validated like typed ones when the change is previewed."""
    return dns_blocklist_catalog.catalog()


@router.get("/dns/records", response_model=list[DnsRecordRow])
async def dns_records(q: str = Query("", max_length=200), db: AsyncSession = Depends(get_db)):
    """Host overrides of all enabled firewalls from the cache, sorted by name; at most 500. `q` matches name, alias, address and description."""
    return await dns_inventory.fleet_records(db, q)


# ── DNS diagnostics (WP-17) ──────────────────────────────────────────────────────────────────────────────────────
# None of these changes a firewall: `resolve` and `blocklist-test` are POSTs because they carry a body and make a firewall run a lookup / a match
# (right `hosts.prepare` like the single-firewall probes, audited per firewall, rate limited), `stats` is a plain read. All three are outside the
# approval register (no write path); see services/dns_diagnostics.py for what bounds them.
@router.post("/dns/resolve", response_model=DnsResolveResponse)
async def dns_resolve(p: DnsResolveRequest, request: Request, db: AsyncSession = Depends(get_db)):
    """Look one name up on up to 20 firewalls (`server` = an upstream of their forwards to test it). One entry per firewall, in the order asked."""
    hosts = [await _host_or_404(db, host_id) for host_id in dict.fromkeys(p.host_ids)]
    return await dns_diagnostics.resolve(db, hosts, p.name, p.server, account_key(request))


@router.get("/hosts/{host_id}/dns/stats", response_model=DnsStats)
async def host_dns_stats(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Queries, cache hits, cache misses and the hit ratio of the Unbound of this firewall (sums only; the counters are not reset)."""
    return await dns_diagnostics.stats(await _live_host(db, host_id))


@router.post("/hosts/{host_id}/dns/blocklist-test", response_model=DnsBlocklistTest)
async def host_dns_blocklist_test(host_id: uuid.UUID, p: DnsBlocklistTestRequest, request: Request, db: AsyncSession = Depends(get_db)):
    """Would the blocklist of this firewall block `domain`? 409 when the inventory shows no active blocklist policy. Matches against the list the
    firewall holds; no lookup is made."""
    return await dns_diagnostics.blocklist_test(db, await _live_host(db, host_id), p.domain, account_key(request))


# ── DNS consistency report (WP-19) ───────────────────────────────────────────────────────────────────────────────
# Hints only, read from the cache: no call to a firewall, no write, nothing in the approval register. R21 (access scopes by host group, planned): the
# report compares firewalls, so a finding that names a firewall outside the scope of the caller has to hide that firewall later (it shows "differs
# from a firewall outside your scope", DESIGN-DNS 3.8); there is no scope in 1.44, so every account with `hosts.read` sees all of it.
@router.get("/dns/consistency", response_model=DnsConsistency)
async def dns_consistency_report(request: Request, db: AsyncSession = Depends(get_db)):
    """Hints over the cached inventories of all enabled firewalls: same name with different targets on firewalls that are no partners, duplicates,
    ambiguous PTR, an override under a forwarded domain, a forward to dnsmasq while dnsmasq answers no DNS, an override that hits a central host alias.
    The last rule names central aliases, so it is evaluated only for a caller with `policy.read`; without it the rule is left out and listed in
    `rules_not_checked` (no error)."""
    return await dns_consistency.report(db, central_aliases=permissions.has(request, "policy.read"))


# ── 1.44 phase 2: one section per package (P2-00). A package adds its routes only in its own section, so the packages do not meet in this file.
# Every route needs a row in route_permissions.py, section `# ── dns` (a comment line `# P2-xx` marks the place).


# ── P2-01 hardening (small)


# ── P2-12 DNS diagnosis E8
# Read only. The upstream state is configuration plus the infra cache of Unbound; the effective local data can carry the names of DHCP clients (`regdhcp`),
# so that route needs `hosts.leases`, is audited without content and is not reachable through the MCP tool (P2-04 pattern).
@router.get("/hosts/{host_id}/dns/upstreams", response_model=DnsUpstreams)
async def host_dns_upstreams(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """The forwards and DNS-over-TLS servers this firewall is configured with and what the infra cache of its Unbound knows about each: reachable or
    lame, round-trip time, TTL. An address the cache does not list has not answered so far ("unknown"). Other servers in the cache are not shown."""
    return await dns_e8_service.upstreams(db, await _live_host(db, host_id))


@router.get("/hosts/{host_id}/dns/localdata", response_model=DnsLocalData)
async def host_dns_localdata(host_id: uuid.UUID, request: Request, q: str = Query("", max_length=200), db: AsyncSession = Depends(get_db)):
    """The effective local data of Unbound (what it really answers itself), filtered by `q` (name or value), at most 200 rows. Needs `hosts.leases`:
    with `regdhcp` it holds names of DHCP clients. Audited (firewall and number of rows, never the rows or `q`); at most one read per firewall and
    account every 10 seconds (429 with the seconds to wait); never stored."""
    host = await _live_host(db, host_id)
    wait = claim(host.id, "localdata", dns_e8_service.LOCALDATA_THROTTLE_SECONDS, account=account_key(request))
    if wait:
        raise api_error(429, ErrorCode.DNS_LOCALDATA_THROTTLED, wait=wait)
    try:
        return await dns_e8_service.localdata(host, q)
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc


# ── 1.46 S3-1 / S3-2: who uses this firewall as a DNS server, and does it answer
# Both read only (nothing is written to a firewall, nothing is in the approval register). The calculation holds networks, interface names, firewall names and
# counts, never a client address or a MAC address, so `hosts.read` is enough. The test makes the firewall run a lookup of one of its own names: like the
# other lookups it needs `hosts.prepare`, is audited once per press and is limited (one per firewall and account every 10 seconds, 429 with the seconds to wait).
CORE_USAGE_FRESH_SECONDS = 10      # "calculate again" reads the firewall again at most this often per firewall and account; in between the copy of the last 30 seconds answers
CORE_PROBE_SECONDS = 10


@router.get("/hosts/{host_id}/dns/core-usage", response_model=DnsCoreUsage)
async def host_dns_core_usage(host_id: uuid.UUID, request: Request, fresh: bool = Query(False), db: AsyncSession = Depends(get_db)):
    """Who is told to use this firewall as DNS (DHCP, Kea, ISC, radvd), who answers on port 53 of which interface, which forwards point at the firewall
    itself, which other managed firewalls use it, and what the calculation does not see. By the configuration: it says nothing about running services."""
    host = await _live_host(db, host_id)
    if fresh and claim(host.id, "core-usage", CORE_USAGE_FRESH_SECONDS, account=account_key(request)):
        fresh = False       # asked again within a few seconds: the copy answers, no error
    try:
        return await dns_core_guard.usage(db, host, fresh=fresh)
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc


@router.post("/hosts/{host_id}/dns/core-probe", response_model=CoreProbe)
async def host_dns_core_probe(host_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    """Make the firewall ask its own DNS service about a name that belongs to it (its host name with domain, or a local entry), on 127.0.0.1 and up to three of
    its interface addresses. Writes nothing; no public name is asked. 429 with the seconds to wait when asked too often."""
    host = await _live_host(db, host_id)
    wait = claim(host.id, "core-probe", CORE_PROBE_SECONDS, account=account_key(request))
    if wait:
        raise api_error(429, ErrorCode.DNS_DIAGNOSTICS_THROTTLED, wait=wait)
    try:
        return await dns_core_probe.probe(db, host)
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc
