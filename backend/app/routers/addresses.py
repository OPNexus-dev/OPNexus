"""Address overview routes (1.44 Phase 2, P2-11): who has which address, across all firewalls. Read only; no write route.

Paths live under /api/addresses/... plus /api/hosts/{id}/dhcp/free (the same router: it belongs to this package). Every route needs a row in
route_permissions.py, section `# ── addresses`.

* `GET /api/addresses?q=`: search over the caches (DHCP cache of P2-07, DNS cache, NAT targets, firewall addresses). `hosts.read`. MAC addresses and ISC
  assignments only with `hosts.leases`; showing them is audited (firewall and number of rows, never the query).
* `GET /api/addresses/leases?q=&host_ids=`: the same query over LIVE leases of at most 10 firewalls. `hosts.leases`, throttled per firewall and account like
  the lease table, audited per firewall (never the query or a row), the rows are never stored or logged (services/dhcp_leases.py).
* `GET /api/addresses/conflicts`: hints (services/address_conflicts.py). `hosts.read`.
* `GET /api/hosts/{host_id}/dhcp/free?subnet=&count=`: free addresses outside all pools. `hosts.read`; configuration only, and with `hosts.leases` the live
  leases are taken into account too (audited like a lease view).

R21 (host filter): every route below reads from a SET of firewalls (`host_ids`); today that set is every enabled firewall (the filter by host
rights of R21 comes before the read, here: `_visible_host_ids`). The query is in the URL (like the other search routes); the audit never records it.
"""
import asyncio
import ipaddress
import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app import permissions
from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.models.network_inventory import NetworkInventory
from app.schemas.addresses import (
    AddressConflicts, AddressLeaseHit, AddressLeaseSearch, AddressSearch, FreeAddresses, KnownNetwork, KnownNetworks,
)
from app.services import address_conflicts, address_index, dhcp_inventory, dhcp_leases, dhcp_service, dns_inventory
from app.services.address_index import MAX_HITS

router = APIRouter(tags=["addresses"])

MAX_LEASE_HOSTS = 10         # the live lease search reads at most this many firewalls per call
LEASE_CONCURRENCY = 3


async def _visible_host_ids(db: AsyncSession, request: Request) -> list[uuid.UUID] | None:
    """R21 hook: the firewalls this caller may read from. None = every enabled firewall (there is no per-firewall right yet); a later host filter
    returns its set here and every route below reads only from it."""
    return None


def _parse_host_ids(raw: str) -> list[uuid.UUID]:
    out: list[uuid.UUID] = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            out.append(uuid.UUID(part))
        except ValueError:
            raise api_error(400, ErrorCode.ADDRESSES_HOST_IDS_INVALID) from None
    return list(dict.fromkeys(out))


async def _audit_personal_hits(hits, request_hosts: dict[str, OpnsenseHost]) -> None:
    """One entry per firewall whose MAC addresses or assignments were part of the answer (rows = how many). Never the query."""
    counts: dict[str, int] = {}
    for hit in hits:
        if hit.host_id and (hit.mac or hit.source == "isc_staticmap"):
            counts[hit.host_id] = counts.get(hit.host_id, 0) + 1
    for host_id, rows in counts.items():
        if host_id in request_hosts:
            await dhcp_leases.audit_personal_view("addresses.search", request_hosts[host_id], rows=rows)


@router.get("/addresses", response_model=AddressSearch)
async def address_search(request: Request, q: str = Query(default="", max_length=128), db: AsyncSession = Depends(get_db)):
    """Search by IP address, network (CIDR), MAC address (part) or name over the caches. Nothing is asked of a firewall. Without `hosts.leases` the answer
    holds no MAC address and no ISC assignment, and a MAC address finds nothing."""
    may_leases = permissions.has(request, "hosts.leases")
    ids = await _visible_host_ids(db, request)
    entries, copies = await address_index.load(db, ids, include_nat=permissions.has(request, "policy.read"))
    hits, truncated = address_index.search(entries, q, may_leases=may_leases)
    if may_leases and hits:
        hosts = {str(h.id): h for h in (await db.scalars(select(OpnsenseHost).where(OpnsenseHost.id.in_([uuid.UUID(c.host_id) for c in copies])))).all()}
        await _audit_personal_hits(hits, hosts)
    return AddressSearch(hits=hits, truncated=truncated, personal_data_included=may_leases, sources=address_index.source_info(copies))


@router.get("/addresses/conflicts", response_model=AddressConflicts)
async def address_conflicts_list(request: Request, db: AsyncSession = Depends(get_db)):
    """Hints about conflicting addresses and names, from the caches (no firewall call)."""
    may_leases = permissions.has(request, "hosts.leases")
    ids = await _visible_host_ids(db, request)
    pairs = await dhcp_inventory.cached_rows(db, ids)
    _, copies = await address_index.load(db, ids)
    dns = {str(host.id): inventory for host, inventory in await dns_inventory.cached_inventories(db)}
    management = {str(host.id): address for host, _ in pairs if (address := address_index.firewall_address(host))}
    return AddressConflicts(conflicts=address_conflicts.evaluate(copies, dns, management, may_leases=may_leases), personal_data_included=may_leases,
                            sources=address_index.source_info(copies))


@router.get("/addresses/leases", response_model=AddressLeaseSearch)
async def address_lease_search(request: Request, q: str = Query(min_length=address_index.MIN_QUERY, max_length=64), host_ids: str = Query(default="", max_length=800),
                               db: AsyncSession = Depends(get_db)):
    """The live lease search over at most 10 firewalls (`host_ids`, comma separated; without it every enabled firewall when there are at most 10). Personal
    data: needs `hosts.leases` (route table); read live, per firewall at most every 10 s and account (a firewall that was read a moment ago is listed in
    `throttled`, the call answers 429 when every one was), audited per firewall (rows only), never stored, never logged."""
    wanted = _parse_host_ids(host_ids)
    if len(wanted) > MAX_LEASE_HOSTS:
        raise api_error(400, ErrorCode.ADDRESSES_TOO_MANY_HOSTS, max=MAX_LEASE_HOSTS)
    allowed = await _visible_host_ids(db, request)
    query = select(OpnsenseHost).order_by(OpnsenseHost.name)
    if wanted:
        query = query.where(OpnsenseHost.id.in_(wanted))
    if allowed is not None:
        query = query.where(OpnsenseHost.id.in_(allowed))
    hosts = list((await db.scalars(query)).all())
    if not wanted and len([h for h in hosts if h.enabled]) > MAX_LEASE_HOSTS:
        raise api_error(400, ErrorCode.ADDRESSES_TOO_MANY_HOSTS, max=MAX_LEASE_HOSTS)
    unavailable = sorted(h.name for h in hosts if not h.enabled)
    account, parsed = dhcp_leases.account_key(request), address_index.parse_query(q)
    gate = asyncio.Semaphore(LEASE_CONCURRENCY)

    async def one(host: OpnsenseHost):
        wait = dhcp_leases.claim(host.id, "leases", dhcp_leases.THROTTLE_SECONDS, account=account)
        if wait:
            return host, None, wait, False
        async with gate:
            services = await dhcp_service.detect(host)
            listed = await dhcp_leases.leases(host, services)
        matched = [row for row in listed.rows if address_index.lease_matches(row, parsed)]
        await dhcp_leases.audit_personal_view("addresses.lease_search", host, rows=len(matched), services=dhcp_leases.read_services(services, listed))
        return host, matched, 0, bool(listed.unavailable)

    results = await asyncio.gather(*(one(h) for h in hosts if h.enabled))
    hits: list[AddressLeaseHit] = []
    throttled: list[str] = []
    waits: list[int] = []
    for host, matched, wait, incomplete in results:
        if matched is None:
            throttled.append(host.name)
            waits.append(wait)
            continue
        if incomplete:
            unavailable.append(host.name)
        hits += [AddressLeaseHit(host_id=str(host.id), host_name=host.name, lease=row) for row in matched]
    if results and len(throttled) == len(results):
        raise api_error(429, ErrorCode.DHCP_LEASES_THROTTLED, wait=min(waits))
    return AddressLeaseSearch(hits=hits[:MAX_HITS], truncated=len(hits) > MAX_HITS, unavailable=sorted(set(unavailable)), throttled=sorted(throttled))


@router.get("/addresses/networks", response_model=KnownNetworks)
async def address_networks(request: Request, db: AsyncSession = Depends(get_db)):
    """The IPv4 networks the firewalls have an interface in (from the stored DHCP copies, no firewall call): what the free-address search offers."""
    _, copies = await address_index.load(db, await _visible_host_ids(db, request))
    return KnownNetworks(networks=[KnownNetwork(network=str(net), hosts=names, wan=wan) for net, names, wan in address_index.known_networks(copies)])


@router.get("/addresses/free", response_model=FreeAddresses)
async def free_addresses_network(request: Request, network: str = Query(max_length=64), count: int = Query(default=10, ge=1, le=address_index.MAX_FREE),
                                 db: AsyncSession = Depends(get_db)):
    """The first free IPv4 addresses of a network, judged over ALL firewalls together: an address any firewall uses (interface, virtual IP, management
    address, reservation, DNS override, NAT target) or hands out from a pool is not free. With `hosts.leases` the live leases of the firewalls that have
    an interface in this network are read too (at most 10, throttled per firewall, audited like a lease view); `basis` says how far that worked."""
    try:
        net = ipaddress.ip_network(network.strip(), strict=False)
    except ValueError:
        raise api_error(400, ErrorCode.ADDRESSES_SUBNET_INVALID) from None
    if net.version != 4:
        raise api_error(400, ErrorCode.ADDRESSES_SUBNET_INVALID)
    if net.prefixlen < address_index.MIN_PREFIX:
        raise api_error(400, ErrorCode.ADDRESSES_SUBNET_TOO_LARGE, min_prefix=address_index.MIN_PREFIX)
    ids = await _visible_host_ids(db, request)
    entries, copies = await address_index.load(db, ids, include_nat=permissions.has(request, "policy.read"))
    if not any(c.fetched_at for c in copies):
        raise api_error(409, ErrorCode.ADDRESSES_NO_DATA)
    basis, extra = "config_only", []
    members = address_index.hosts_in_network(copies, net)
    if permissions.has(request, "hosts.leases") and members:
        hosts = {h.id: h for h in (await db.scalars(select(OpnsenseHost).where(OpnsenseHost.id.in_([uuid.UUID(c.host_id) for c in members])))).all()}
        readable = [hosts[uuid.UUID(c.host_id)] for c in members if uuid.UUID(c.host_id) in hosts and hosts[uuid.UUID(c.host_id)].enabled][:MAX_LEASE_HOSTS]
        account, gate = dhcp_leases.account_key(request), asyncio.Semaphore(LEASE_CONCURRENCY)

        async def one(host: OpnsenseHost):
            if dhcp_leases.claim(host.id, "leases", dhcp_leases.THROTTLE_SECONDS, account=account):
                return "leases_throttled", []
            async with gate:
                services = await dhcp_service.detect(host)
                listed = await dhcp_leases.leases(host, services)
            await dhcp_leases.audit_personal_view("addresses.free", host, rows=len(listed.rows), services=dhcp_leases.read_services(services, listed))
            ints = [int(ip) for lease in listed.rows if (ip := address_index.ip_of(lease.address)) is not None and ip.version == 4]
            return ("leases_unavailable" if listed.unavailable else "with_leases"), ints

        results = await asyncio.gather(*(one(h) for h in readable))
        for _, ints in results:
            extra += ints
        states = {state for state, _ in results}
        if states:
            basis = next((s for s in ("leases_unavailable", "leases_throttled") if s in states), "with_leases")
    newest = [c.fetched_at for c in copies if c.fetched_at]
    return FreeAddresses(subnet=str(net), addresses=address_index.free_in_network(copies, entries, net, count, extra_used=extra), basis=basis,
                         fetched_at=min(newest).isoformat() if newest else None, hosts=sorted(c.host_name for c in members))


@router.get("/hosts/{host_id}/dhcp/free", response_model=FreeAddresses)
async def dhcp_free_addresses(host_id: uuid.UUID, request: Request, subnet: str = Query(max_length=64), count: int = Query(default=5, ge=1, le=address_index.MAX_FREE),
                              db: AsyncSession = Depends(get_db)):
    """The first free IPv4 addresses of a network: not in any pool, not an interface or virtual IP, not reserved or assigned. Configuration only
    (`basis` "config_only") - active leases are not considered for a caller without `hosts.leases`; with it the live leases of this firewall are read
    (throttled, audited like a lease view) and `basis` says whether that worked."""
    host = await db.get(OpnsenseHost, host_id)
    if host is None:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    try:
        network = ipaddress.ip_network(subnet.strip(), strict=False)
    except ValueError:
        raise api_error(400, ErrorCode.ADDRESSES_SUBNET_INVALID) from None
    if network.version != 4:
        raise api_error(400, ErrorCode.ADDRESSES_SUBNET_INVALID)
    if network.prefixlen < address_index.MIN_PREFIX:
        raise api_error(400, ErrorCode.ADDRESSES_SUBNET_TOO_LARGE, min_prefix=address_index.MIN_PREFIX)
    allowed = await _visible_host_ids(db, request)
    if allowed is not None and host.id not in allowed:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    row = await db.get(NetworkInventory, (host.id, dhcp_inventory.AREA))
    copy = dhcp_inventory.copy_of(host, row)
    if copy.fetched_at is None:
        raise api_error(409, ErrorCode.ADDRESSES_NO_DATA)
    basis, extra = "config_only", []
    if permissions.has(request, "hosts.leases") and host.enabled:
        if dhcp_leases.claim(host.id, "leases", dhcp_leases.THROTTLE_SECONDS, account=dhcp_leases.account_key(request)):
            basis = "leases_throttled"
        else:
            services = await dhcp_service.detect(host)
            listed = await dhcp_leases.leases(host, services)
            extra = [int(ip) for lease in listed.rows if (ip := address_index.ip_of(lease.address)) is not None and ip.version == 4]
            basis = "leases_unavailable" if listed.unavailable else "with_leases"
            await dhcp_leases.audit_personal_view("addresses.free", host, rows=len(listed.rows), services=dhcp_leases.read_services(services, listed))
    return FreeAddresses(subnet=str(network), addresses=address_index.free_addresses(copy, network, count, extra_used=extra), basis=basis,
                         fetched_at=copy.fetched_at.isoformat())
