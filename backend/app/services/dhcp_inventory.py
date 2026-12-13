"""DHCP inventory cache (1.44 Phase 2, P2-07): what the three DHCP services of a firewall are configured with, kept per host.

Read side only: nothing here writes to a firewall. The data comes from what OPNexus already reads for the network pages (`get_host_network`: interfaces,
virtual IPs, dnsmasq hosts and ranges, Kea subnets and reservations), from the service detection (`dhcp_service.detect`) and, for ISC, from the NEWEST
LOCAL BACKUP (`isc_source.from_backup`, at most 7 days old; never an extra download of the config.xml). It is stored whitelisted in `network_inventory`
(area "dhcp", no migration) so that the address overview, the conflict hints and the later sampler need no fan-out to the firewalls on every click.

**No lease is ever read or stored here.** The module does not import `dhcp_leases`, asks for no lease endpoint, and its model (schemas/dhcp.py,
`HostDhcpData`) has no field for a lease (test_dhcp_inventory_never_holds_lease_rows). Reservations and ISC static assignments hold MAC addresses and
names: configuration, kept as the network pages show it; whoever reads the cache decides who may see them (the address overview: `hosts.leases`).
Secrets (the Kea DDNS key, the CARP password, `ddnsdomainkey`, `omapikey`) are not in any structure that reaches this module.

Where it runs: the leader job (main.py `_network_inventory_loop`, every 15 minutes, firewall after firewall, enabled ones only) through `refresh_all`;
`refresh_host` for a forced read (throttled like the DNS one when not forced). Limits as for DNS (Q7-06): every text is cleaned and cut by
`text_clean`, a section keeps at most `MAX_SECTION_ROWS` rows (the rest is dropped and the section is named in `truncated`), and the JSON that would be
stored may be at most `MAX_JSON_BYTES`: a bigger answer is not stored, the last copy stays and the read is reported as `error = "too_large"`.
The row is removed together with its host (foreign key `ON DELETE CASCADE`).
"""
import asyncio
import json
import logging
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.models.network_inventory import NetworkInventory
from app.schemas.dhcp import (
    DhcpCacheHost, DhcpCacheInterface, DhcpCacheIscInterface, DhcpCacheKeaReservation, DhcpCacheKeaSubnet, DhcpCacheRange, DhcpCacheVip,
    HostDhcpCopy, HostDhcpData, IscConfig, IscStaticMap,
)
from app.schemas.network import HostNetwork
from app.services import dhcp_service, isc_source, network_service, opnsense_client
from app.services.opnsense_client import OpnsenseAPIError
from app.services.text_clean import NAME_LIMIT, TEXT_LIMIT, text_clean

logger = logging.getLogger("opnexus.dhcp_inventory")

AREA = "dhcp"
THROTTLE_SECONDS = 60
MAX_SECTION_ROWS = 5000
MAX_JSON_BYTES = 2 * 1024 * 1024
DHCP_SECTIONS = ("interfaces", "vips", "dhcp_hosts", "dhcp_ranges", "kea_subnets", "kea_reservations")


# ── Building the whitelisted copy (pure) ──────────────────────────────────────────────────────────────────────────

def _t(value: Any, limit: int = NAME_LIMIT) -> str:
    return text_clean(value if isinstance(value, str) else ("" if value is None else str(value)), limit)


def _cap(rows: list, section: str, truncated: list[str]) -> list:
    if len(rows) > MAX_SECTION_ROWS:
        if section not in truncated:
            truncated.append(section)
        return rows[:MAX_SECTION_ROWS]
    return rows


def _isc(config: IscConfig, truncated: list[str]) -> list[DhcpCacheIscInterface]:
    """The ISC interfaces with their ranges and static assignments; all assignments together are cut at MAX_SECTION_ROWS."""
    out: list[DhcpCacheIscInterface] = []
    budget = MAX_SECTION_ROWS
    for interface in config.interfaces:
        maps = interface.staticmaps[:budget]
        if len(maps) < len(interface.staticmaps) and "isc_staticmaps" not in truncated:
            truncated.append("isc_staticmaps")
        budget -= len(maps)
        out.append(DhcpCacheIscInterface(
            if_=_t(interface.if_, 32), enabled=interface.enabled, range_from=_t(interface.range_from, 64), range_to=_t(interface.range_to, 64),
            staticmaps=[IscStaticMap(mac=_t(m.mac, 32).lower(), ipaddr=_t(m.ipaddr, 64), hostname=_t(m.hostname), description=_t(m.description, TEXT_LIMIT),
                                     own_dns=m.own_dns) for m in maps]))
    return out


def build(net: HostNetwork, services, kea_ha: bool | None, isc: IscConfig | None, isc_state: str, isc_backup_at: datetime | None) -> HostDhcpData:
    """The cache content of one firewall from what was read. Every field is picked by name (a whitelist) and cleaned."""
    truncated: list[str] = []
    interfaces = [
        DhcpCacheInterface(identifier=_t(i.identifier or "", 32), device=_t(i.device, 64), description=_t(i.description, 128), enabled=i.enabled,
                           addresses=[_t(a.address, 64) for a in i.addresses if not a.vhid and a.address][:64])
        for i in _cap(net.interfaces, "interfaces", truncated)]
    vips = [DhcpCacheVip(uuid=_t(v.uuid, 64), interface=_t(v.interface, 64), mode=_t(v.mode, 32), address=_t(v.address, 64), vhid=_t(v.vhid, 8) or None,
                         description=_t(v.description, TEXT_LIMIT)) for v in _cap(net.vips, "vips", truncated)]
    hosts = [DhcpCacheHost(uuid=_t(h.uuid, 64), host=_t(h.host), domain=_t(h.domain), ip=_t(h.ip, 64), hwaddr=_t(h.hwaddr, 32).lower(),
                           description=_t(h.description, TEXT_LIMIT)) for h in _cap(net.dhcp_hosts, "dhcp_hosts", truncated)]
    ranges = [DhcpCacheRange(uuid=_t(r.uuid, 64), interface=_t(r.interface, 64), start_addr=_t(r.start_addr, 64), end_addr=_t(r.end_addr, 64),
                             subnet_mask=_t(r.subnet_mask, 64), nosync=r.nosync, description=_t(r.description, TEXT_LIMIT))
              for r in _cap(net.dhcp_ranges, "dhcp_ranges", truncated)]
    subnets = [DhcpCacheKeaSubnet(uuid=_t(s.uuid, 64), subnet=_t(s.subnet, 64), pools=_t(s.pools, 1024), description=_t(s.description, TEXT_LIMIT))
               for s in _cap(net.kea_subnets, "kea_subnets", truncated)]
    reservations = [DhcpCacheKeaReservation(uuid=_t(r.uuid, 64), subnet=_t(r.subnet, 64), ip_address=_t(r.ip_address, 64), hw_address=_t(r.hw_address, 32).lower(),
                                            hostname=_t(r.hostname), description=_t(r.description, TEXT_LIMIT))
                    for r in _cap(net.kea_reservations, "kea_reservations", truncated)]
    return HostDhcpData(
        services=services, kea_ha=kea_ha, interfaces=interfaces, vips=vips, dnsmasq_hosts=hosts, dnsmasq_ranges=ranges, kea_subnets=subnets,
        kea_reservations=reservations, isc=_isc(isc, truncated) if isc is not None else [], isc_state=isc_state, isc_backup_at=isc_backup_at,
        unavailable=[s for s in net.unavailable if s in DHCP_SECTIONS], truncated=truncated)


def _flag(value: Any) -> bool:
    return value in ("1", 1, True)


async def _kea_ha(host: OpnsenseHost) -> bool | None:
    """Kea `ha.enabled` of `GET /kea/dhcpv4/get` (shape: fixture kea_dhcpv4_get_ha, derived; UNCHECKED live). Only that one flag is taken."""
    try:
        answer = await opnsense_client.kea_dhcpv4_settings(host)
    except OpnsenseAPIError:
        return None
    root = answer.get("dhcpv4") if isinstance(answer, dict) else None
    ha = root.get("ha") if isinstance(root, dict) else None
    return _flag(ha.get("enabled")) if isinstance(ha, dict) else None


# ── Reading a firewall ────────────────────────────────────────────────────────────────────────────────────────────

class TooLarge(ValueError):
    """What would be stored for a firewall is bigger than MAX_JSON_BYTES."""


def _error_code(exc: Exception) -> str:
    if isinstance(exc, TooLarge):
        return "too_large"
    if isinstance(exc, ValueError):
        return "invalid_answer"
    return "unreachable"


async def collect(host: OpnsenseHost) -> HostDhcpData:
    """Read one firewall (configuration only). Raises OpnsenseAPIError when the interface list itself cannot be read (the firewall is down); every
    other part that cannot be read is named in `unavailable` or in the state of the ISC part."""
    net = await network_service.get_host_network(host)
    services = await dhcp_service.detect(host, fresh=True)
    kea_ha = await _kea_ha(host) if services.kea.installed is True else None
    isc, at, state = None, None, "none"
    if services.isc.installed is True:
        isc, at, state = await asyncio.to_thread(isc_source.from_backup_state, host.id)
        state = {"none": "no_backup"}.get(state, state)
    return build(net, services, kea_ha, isc, state, at)


# ── Cache ─────────────────────────────────────────────────────────────────────────────────────────────────────────

_locks: dict[str, asyncio.Lock] = {}
_attempts: dict[str, float] = {}


def _lock(host: OpnsenseHost) -> asyncio.Lock:
    return _locks.setdefault(str(host.id), asyncio.Lock())


def _copy(host: OpnsenseHost, row: NetworkInventory | None) -> HostDhcpCopy:
    base = dict(host_id=str(host.id), host_name=host.name, cluster_name=host.cluster_name)
    if row is None:
        return HostDhcpCopy(**base)
    try:
        data = HostDhcpData.model_validate(row.data or {})
    except ValueError:      # a cache written by another version: show nothing rather than guess
        data = HostDhcpData()
    return HostDhcpCopy(**base, fetched_at=row.fetched_at, error=row.error, data=data)


async def _row(db: AsyncSession, host: OpnsenseHost) -> NetworkInventory | None:
    return await db.get(NetworkInventory, (host.id, AREA))


async def _read_and_store(db: AsyncSession, host: OpnsenseHost) -> NetworkInventory:
    row = await _row(db, host)
    _attempts[str(host.id)] = time.monotonic()
    try:
        payload = (await collect(host)).model_dump(mode="json")
        if len(json.dumps(payload, separators=(",", ":"))) > MAX_JSON_BYTES:     # the row stays as it was; only the error is noted
            raise TooLarge("inventory too large")
    except (OpnsenseAPIError, ValueError) as exc:
        logger.info("DHCP inventory of %s not read: %s", host.name, exc.__class__.__name__)
        if row is None:
            row = NetworkInventory(host_id=host.id, area=AREA, data={})
            db.add(row)
        row.error = _error_code(exc)
    else:
        if row is None:
            row = NetworkInventory(host_id=host.id, area=AREA)
            db.add(row)
        row.data, row.fetched_at, row.error = payload, datetime.now(timezone.utc), None
    try:
        await db.commit()
    except IntegrityError:   # the other backend of a pair stored its first read at the same moment: take theirs
        await db.rollback()
        await db.refresh(host)
        row = await _row(db, host) or row
    return row


async def refresh_host(db: AsyncSession, host: OpnsenseHost, *, force: bool = False) -> HostDhcpCopy:
    """Read the firewall again. Without `force` a read or an attempt of the last 60 seconds answers from the cache."""
    async with _lock(host):
        row = await _row(db, host)
        if not force:
            tried = _attempts.get(str(host.id))
            recent_read = (row is not None and row.error is None and row.fetched_at is not None
                           and datetime.now(timezone.utc) - row.fetched_at < timedelta(seconds=THROTTLE_SECONDS))
            recent_try = tried is not None and time.monotonic() - tried < THROTTLE_SECONDS
            if row is not None and (recent_read or recent_try):
                return _copy(host, row)
        return _copy(host, await _read_and_store(db, host))


async def refresh_after_change(host_id) -> None:
    """Read the DHCP side of the firewall again after OPNexus wrote DHCP data (live 1.44 LE-2 / LE-5): the pool sampler and the DHCP pages follow this copy,
    and a Kea that was switched on a moment ago showed up in the sampler only 15 minutes later. The cached service detection is dropped first (it is five
    minutes old otherwise, so the next preview would still block on a service that was switched off a moment ago). Run as a background task after the answer
    of the change went out (own session); ignores the 60-second throttle; never raises, a failed read leaves the old copy for the 15-minute job."""
    dhcp_service.forget(host_id)
    try:
        async with SessionLocal() as db:
            host = await db.get(OpnsenseHost, host_id)
            if host is not None and host.enabled:
                await refresh_host(db, host, force=True)
    except Exception:
        logger.info("DHCP inventory refresh after a change of %s failed", host_id)


async def refresh_all(db: AsyncSession) -> int:
    """The leader job: every enabled firewall, one after the other; an error is stored per host and never stops the loop (ids copied first and each
    firewall loaded again before it is read, as in dns_inventory.refresh_all, S-3)."""
    found = (await db.execute(select(OpnsenseHost.id, OpnsenseHost.name).where(OpnsenseHost.enabled.is_(True)).order_by(OpnsenseHost.name))).all()
    for host_id, name in [(row.id, row.name) for row in found]:
        try:
            host = await db.get(OpnsenseHost, host_id)
            if host is None or not host.enabled:
                continue
            await refresh_host(db, host, force=True)
        except Exception:   # a bug in one firewall's answer must not stop the others
            logger.exception("DHCP inventory of %s failed", name)
            await db.rollback()
    return len(found)


async def cached_rows(db: AsyncSession, host_ids: list | None = None) -> list[tuple[OpnsenseHost, NetworkInventory | None]]:
    """Every enabled firewall (or those of `host_ids`) with its stored row (None = never tried); reads the database only (no firewall call, no lease)."""
    query = select(OpnsenseHost).where(OpnsenseHost.enabled.is_(True)).order_by(OpnsenseHost.name)
    if host_ids is not None:
        query = query.where(OpnsenseHost.id.in_(host_ids))
    hosts = (await db.scalars(query)).all()
    rows = {row.host_id: row for row in (await db.scalars(select(NetworkInventory).where(NetworkInventory.area == AREA))).all()}
    return [(host, rows.get(host.id)) for host in hosts]


def copy_of(host: OpnsenseHost, row: NetworkInventory | None) -> HostDhcpCopy:
    return _copy(host, row)


async def cached(db: AsyncSession, host_ids: list | None = None) -> list[HostDhcpCopy]:
    """Every enabled firewall (or those of `host_ids`) with its cached copy (`fetched_at` None = never read)."""
    return [_copy(host, row) for host, row in await cached_rows(db, host_ids)]
