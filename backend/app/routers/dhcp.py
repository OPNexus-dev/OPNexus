"""DHCP routes of the 1.44 strand (R31). WP-11: the overview (active DHCP service); WP-14: leases and the ISC configuration; WP-16: the checks.

Paths live under /api/hosts/{host_id}/dhcp/... (plan 1.44, B2). Every route needs a row in route_permissions.py,
section `# ── dhcp`. Writes go through POST /api/hosts/{host_id}/network/changes, not through this router (B3).

Lease data (WP-14) is personal: the lease route needs the permission `hosts.leases` (every /api answer carries `Cache-Control: no-store`, see
security_middleware.py), and nothing
of it is stored or logged (services/dhcp_leases.py); only the fact that somebody looked is audited (P2-04, no content). It takes no filter in
the URL: the table is filtered in the browser, so no host name ends up in an access log.

Every route here that asks the firewall live refuses a firewall that is switched off in OPNexus (409 `HOST_IST_DEAKTIVIERT`, P2-01, Q7-15) before
any call; the per-firewall read limits also count per account (`dhcp_leases.claim(..., account=...)`).
"""
import uuid

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app import permissions
from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.routers.hosts import _upstream_error
from app.schemas.dhcp import DhcpChecks, DhcpMore, DhcpOverview, IscConfig, KeaHaCluster, KeaHaNode, LeaseList
from app.schemas.kea_ha_state import KeaHaState
from app.services import dhcp_checks, dhcp_leases, dhcp_option_checks, dhcp_more_service, dhcp_service, kea_ha_checks, kea_ha_cluster, kea_ha_service, kea_ha_state_service, isc_source, naming_sampler, network_batch_service, network_service
from app.schemas.naming import DhcpUsage, DnsUsage
from app.services.opnsense_client import OpnsenseAPIError

router = APIRouter(tags=["dhcp"])


async def _live_host(db: AsyncSession, host_id: uuid.UUID) -> OpnsenseHost:
    """The firewall for a route that asks it live (Q7-15): 404 when unknown, 409 `HOST_IST_DEAKTIVIERT` when it is switched off in OPNexus."""
    host = await db.get(OpnsenseHost, host_id)
    if not host:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    if not host.enabled:
        raise api_error(409, ErrorCode.HOST_IST_DEAKTIVIERT)
    return host


async def _isc_parsed(host: OpnsenseHost, request: Request) -> tuple[IscConfig | None, str]:
    """The ISC section of the firewall for this caller: the shared read of services/isc_source.py (P2-07; one download per page load for the
    overview and the checks, S-6), counted per account."""
    return await isc_source.live(host, account=dhcp_leases.account_key(request))


async def _isc_config(host: OpnsenseHost, request: Request) -> tuple[IscConfig | None, str]:
    """The ISC section for the overview. Without `hosts.leases` the static assignments (MAC addresses, names) are left out."""
    config, status = await _isc_parsed(host, request)
    if config is not None and not permissions.has(request, "hosts.leases"):
        for interface in config.interfaces:
            interface.staticmaps = []
        config.staticmaps_hidden = True
    return config, status


@router.get("/hosts/{host_id}/dhcp", response_model=DhcpOverview)
async def dhcp_overview(host_id: uuid.UUID, request: Request, fresh: bool = False, db: AsyncSession = Depends(get_db)):
    """Which DHCP service is active on this firewall (cached for 300 s, `?fresh=1` reads again - at most every 30 s per firewall, sooner it
    answers from the cache without an error), plus the ISC configuration when the ISC plugin is installed (read from the config.xml, read only)."""
    host = await _live_host(db, host_id)
    if fresh and dhcp_leases.claim(host.id, "dhcp_fresh", dhcp_leases.FRESH_THROTTLE_SECONDS):
        fresh = False          # asked again within 30 s: the cached answer, no firewall call, no error (Q7-07)
    services = await dhcp_service.detect(host, fresh=fresh)
    isc, status = (await _isc_config(host, request)) if services.isc.installed is True else (None, "none")
    if isc is not None and not isc.staticmaps_hidden:          # G4 fix: the static assignments (MAC addresses, names) were shown: the fact is audited, like `migration.view`
        assigned = sum(len(i.staticmaps) for i in isc.interfaces)
        if assigned:
            await dhcp_leases.audit_personal_view("isc.view", host, rows=assigned, services=["isc"])
    ha = await kea_ha_service.read_cached(host) if services.kea.installed is True else None       # P2-09: configuration only, no secret
    return DhcpOverview(host_id=str(host.id), services=services, isc=isc, isc_status=status,
                        kea_ha=ha.ha if ha else None, kea_ha_status=ha.status if ha else "none")


@router.get("/hosts/{host_id}/dhcp/leases", response_model=LeaseList)
async def dhcp_leases_list(host_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    """The DHCP leases of this firewall, read live from the services that are installed and on (dnsmasq, Kea, ISC). Needs `hosts.leases`
    (route table). Never stored or logged; at most one read per firewall and account every 10 seconds (429 with the seconds to wait). Looking at
    the table is audited (`dhcp` / `leases.view`: firewall, number of rows, services - no content)."""
    host = await _live_host(db, host_id)
    wait = dhcp_leases.claim(host.id, "leases", dhcp_leases.THROTTLE_SECONDS, account=dhcp_leases.account_key(request))
    if wait:
        raise api_error(429, ErrorCode.DHCP_LEASES_THROTTLED, wait=wait)
    services = await dhcp_service.detect(host)
    listed = await dhcp_leases.leases(host, services)
    if not listed.rows and not dhcp_leases.claim(host.id, "dhcp_fresh", dhcp_leases.FRESH_THROTTLE_SECONDS):
        # F-D3: an empty table may rest on a cached detection that is out of date (Kea switched on since, cached for 300 s): read the detection fresh
        # (the limit of `?fresh=1`: at most every 30 s per firewall) and ask again when the services are not what they were.
        again = await dhcp_service.detect(host, fresh=True)
        if again != services:
            services = again
            listed = await dhcp_leases.leases(host, services)
    await dhcp_leases.audit_personal_view("leases.view", host, rows=len(listed.rows), services=dhcp_leases.read_services(services, listed))
    return listed


async def _isc_for_checks(host: OpnsenseHost, installed: bool | None, request: Request) -> tuple[IscConfig | None, str]:
    """The ISC configuration for the checks, with the static assignments (they carry MAC addresses and names: the checks use them, a finding
    names them only for a caller with `hosts.leases`, see dhcp_checks). The same read and the same copy as the overview (`_isc_parsed`)."""
    if installed is not True:
        return None, "none"
    return await _isc_parsed(host, request)


@router.get("/hosts/{host_id}/dhcp/checks", response_model=DhcpChecks)
async def dhcp_checks_list(host_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    """The check catalogue (what OPNsense does not check itself) over dnsmasq, Kea and ISC of this firewall. Needs `hosts.read`. Leases are read
    only for a caller who holds `hosts.leases`; without it `dhcp.reservation_lease_conflict` is undecided (`needs_hosts_leases`). The findings
    carry no MAC address, name or lease content; nothing is stored."""
    host = await _live_host(db, host_id)
    try:
        net = await network_service.get_host_network(host)
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc
    services = await dhcp_service.detect(host)
    may_see_leases = permissions.has(request, "hosts.leases")
    isc, isc_status = await _isc_for_checks(host, services.isc.installed, request)
    inv = dhcp_checks.build_inventory(net, services, isc, isc_status, show_isc_assignments=may_see_leases)
    leases = None
    reason, partial = "needs_hosts_leases", False
    if may_see_leases:
        if not dhcp_checks.needs_leases(inv):
            leases = []           # no reservation with an address and a MAC address: nothing can conflict, no lease is read
        elif dhcp_leases.claim(host.id, "checks_leases", dhcp_leases.THROTTLE_SECONDS, account=dhcp_leases.account_key(request)):
            reason = "throttled"
        else:
            listed = await dhcp_leases.leases(host, services)
            leases = listed.rows
            partial = bool(listed.unavailable) or listed.stats.get("truncated") == 1
            reason = "leases_unavailable" if listed.unavailable else "leases_truncated"
    # P2-14: the two option checks need reads of their own (option list, references, boot fields); only while Kea is there and not known to be off.
    options = await dhcp_option_checks.read(host) if services.kea.installed is True and services.kea.enabled is not False else None
    findings = dhcp_checks.evaluate(inv, leases, leases_reason=reason, leases_partial=partial, options=options)
    ha = await kea_ha_service.read_cached(host) if services.kea.installed is True else None       # P2-09
    return DhcpChecks(host_id=str(host.id), findings=findings, backend=services.backend, isc_status=isc_status, unavailable=inv.unavailable,
                      kea_ha_findings=kea_ha_checks.node_findings(ha) if ha else [])


# ── 1.44 phase 2: one section per package (P2-00). A package adds its routes only in its own section, so the packages do not meet in this file.
# Every route needs a row in route_permissions.py, section `# ── dhcp` (a comment line `# P2-xx` marks the place).


# ── P2-01 hardening (small)


# ── P2-04 privacy (audit of lease views, MCP block)


# ── P2-07 ISC source and DHCP inventory cache


# ── P2-08 pool usage sampler
# Numbers from the sampler (services/naming_sampler.py), read from the database: no firewall is asked, no lease is in the answer. The DNS counterpart
# `/dns/usage` sits here with it (one package, one section).
async def _host_row(db: AsyncSession, host_id: uuid.UUID) -> OpnsenseHost:
    host = await db.get(OpnsenseHost, host_id)
    if not host:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    return host


@router.get("/hosts/{host_id}/dhcp/usage", response_model=DhcpUsage)
async def dhcp_pool_usage(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """How full each DHCP pool of the firewall is (last sample) and its last 24 hours in 15-minute steps. Numbers only."""
    await _host_row(db, host_id)
    return await naming_sampler.dhcp_usage(db, host_id)


@router.get("/hosts/{host_id}/dns/usage", response_model=DnsUsage)
async def dns_usage(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """What Unbound answered in the last 24 hours (queries and cache hits per 15 minutes) and its sums since the start. Numbers only."""
    await _host_row(db, host_id)
    return await naming_sampler.dns_usage(db, host_id)



# ── P2-09 Kea HA (read and check)
# Configuration only: OPNsense has no call for the running HA state of Kea, and OPNexus writes none of it (plan 1.44 phase 2, decision P2).
@router.get("/hosts/{host_id}/dhcp/ha", response_model=KeaHaNode)
async def dhcp_kea_ha(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """The Kea HA settings of this firewall (HA on/off, the name it uses, the peers with role and host/port of their URL) and the checks that need
    this node only. `status` "none" = Kea is not installed, "unavailable" = it could not be read. No secret, nothing stored."""
    host = await _live_host(db, host_id)
    services = await dhcp_service.detect(host)
    if services.kea.installed is False:
        return KeaHaNode(host_id=str(host.id), status="none")
    read = await kea_ha_service.read_cached(host, stored_peers=True)
    # a half-finished setup: the rows are saved (the configuration says "HA on") but Kea has not been told; the card says so instead of "HA on" (1.45 rc2, F-A)
    saved = await network_batch_service.saved_pending(db, host) if read.status == "ok" else None
    return KeaHaNode(host_id=str(host.id), status=read.status, kea_ha=read.ha, findings=kea_ha_checks.node_findings(read), saved_batch=saved)


# ── 1.45 K4: the running state of the pair, from the Kea log (read only; nothing of the log is kept or returned but the normalised state)
@router.get("/hosts/{host_id}/dhcp/ha/state", response_model=KeaHaState)
async def dhcp_kea_ha_state(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """The state of this node in its Kea HA pair (waiting, syncing, ready, hot-standby, partner-down, or unknown), the state of the partner as the node
    last saw it, the time of the last change, whether and since when the partner is cut off, and the last few changes. One read of the Kea log
    (30 s cached); needs the OPNsense right `page-diagnostics-logs-kea` (`status` "forbidden" without it). No line in the log = "unknown", never
    "healthy". Also the check `dhcp.kea_single_node`. No log line, MAC address or client id leaves."""
    host = await _live_host(db, host_id)
    services = await dhcp_service.detect(host)
    if services.kea.installed is False:
        return KeaHaState(host_id=str(host.id), status="none")
    read = await kea_ha_service.read_cached(host)
    if read.status != "ok" or read.ha is None:
        return KeaHaState(host_id=str(host.id), status="none" if read.status == "none" else "unavailable")
    if not read.ha.enabled:
        return KeaHaState(host_id=str(host.id), status="ok", ha_enabled=False)
    state = await kea_ha_state_service.observe(host, read.ha)
    nodes = 1
    if host.cluster_name:
        nodes = len((await db.scalars(select(OpnsenseHost.id).where(OpnsenseHost.cluster_name == host.cluster_name, OpnsenseHost.enabled.is_(True)))).all())
    finding = kea_ha_checks.single_node_finding(read, state, nodes)
    return state.model_copy(update={"host_id": str(host.id), "findings": [finding] if finding else []})


@router.get("/clusters/{cluster_name}/dhcp/ha", response_model=KeaHaCluster)
async def dhcp_kea_ha_cluster(cluster_name: str, db: AsyncSession = Depends(get_db)):
    """The Kea HA settings of the enabled nodes of a cluster compared: same name on both nodes, peer lists, HA on one node only, peer URLs that
    are no node address, lease skew (needs the sampler), Kea missing from the HA config sync. Reads every node; writes nothing."""
    hosts = (await db.scalars(select(OpnsenseHost).where(OpnsenseHost.cluster_name == cluster_name, OpnsenseHost.enabled.is_(True))
                              .order_by(OpnsenseHost.name))).all()
    return await kea_ha_cluster.compare(db, cluster_name, list(hosts))


# ── P2-10 inventory DHCPv6, RA, relay, Kea v6, DDNS (read only)
# OPNexus manages none of these services; the route only shows what the firewall has configured. Every section has its own status, no secret is read.
@router.get("/hosts/{host_id}/dhcp/more", response_model=DhcpMore)
async def dhcp_more(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Router advertisements (radvd), DHCP relay, Kea DHCPv6, the Kea DDNS daemon and the DDNS zones of the Kea subnets, and the IPv6/RA ranges of
    dnsmasq. Read only; a section the firewall does not deliver (no privilege, older OPNsense, service not installed) is `unavailable` and the others
    still answer. The DDNS keys are never read."""
    return await dhcp_more_service.read(await _live_host(db, host_id))


# ── P2-13 move ISC -> Kea, stage 1 (report)
