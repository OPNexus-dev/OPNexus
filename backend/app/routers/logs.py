import ipaddress
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.database import get_db
from app.models.host import OpnsenseHost
from app.models.log_entry import FirewallLogEntry
from app.schemas.logs import LogEntryRead, LogFilterOptions, LogSearchResult, LogSettingsRead, LogSettingsUpdate, LogStatCount, LogStats
from app.services import disk_guard, edit_version, log_ingest_service, log_rule_service, log_settings_service

router = APIRouter(prefix="/logs", tags=["logs"])


async def _settings_with_usage(db: AsyncSession, row) -> LogSettingsRead:
    usage = await log_ingest_service.storage_usage(db)
    data = LogSettingsRead.model_validate(row)
    oldest, newest = (await db.execute(select(func.min(FirewallLogEntry.timestamp), func.max(FirewallLogEntry.timestamp)))).one()
    span = (newest - oldest).total_seconds() if oldest else 0
    per_day = int(usage["live_bytes"] * 86400 / span) if span >= 3600 and usage["live_bytes"] else None
    space = disk_guard.free_space()
    return data.model_copy(update={"used_bytes": usage["used_bytes"], "entries": usage["entries"], "oldest_at": oldest,
                                   "newest_at": newest, "bytes_per_day": per_day,
                                   "disk_free_bytes": space[0] if space else None, "disk_total_bytes": space[1] if space else None,
                                   "ingest_paused": disk_guard.is_paused(), "version": log_settings_service.version_of(row)})


@router.get("/settings", response_model=LogSettingsRead)
async def read_log_settings(db: AsyncSession = Depends(get_db)):
    return await _settings_with_usage(db, await log_settings_service.get_settings(db))


@router.put("/settings", response_model=LogSettingsRead)
async def update_log_settings(payload: LogSettingsUpdate, db: AsyncSession = Depends(get_db)):
    row = await log_settings_service.get_settings(db)
    await edit_version.check(db, payload.expected_version, log_settings_service.version_of(row))    # no audit entry for these settings: no name to give
    return await _settings_with_usage(db, await log_settings_service.update_settings(db, payload))

# Aggregated over the same filter set as /logs itself (host/cluster/time
# range), not a generic analytics engine — a handful of fixed queries.
_TOP_N = 10
# Actions counted as "blocked" for the top-sources aggregate. OPNsense's
# firewall log action vocabulary is effectively pass/block/reject.
_BLOCKED_ACTIONS = ("block", "reject")


def _ip(value: str) -> str | None:
    """An address filter must be one exact IP (any notation of it); anything else is refused, not silently ignored."""
    value = (value or "").strip()
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise api_error(422, ErrorCode.LOG_FILTER_INVALID, value=value[:64]) from None


def _base_filters(
    host_id: uuid.UUID | None,
    action: str | None,
    interface: str | None,
    protocol: str | None,
    q: str,
    since: datetime | None,
    until: datetime | None,
    src: str | None = None,
    dst: str | None = None,
    port: int | None = None,
) -> list:
    clauses = []
    if src:
        clauses.append(FirewallLogEntry.source_net == src)
    if dst:
        clauses.append(FirewallLogEntry.destination_net == dst)
    if port is not None:   # either side: the port a client used or the port it talked to
        clauses.append(or_(FirewallLogEntry.source_port == str(port), FirewallLogEntry.destination_port == str(port)))
    if host_id is not None:
        clauses.append(FirewallLogEntry.host_id == host_id)
    if action:
        clauses.append(FirewallLogEntry.action == action)
    if interface:
        clauses.append(FirewallLogEntry.interface == interface)
    if protocol:
        clauses.append(FirewallLogEntry.protocol == protocol)
    if since:
        clauses.append(FirewallLogEntry.timestamp >= since)
    if until:
        clauses.append(FirewallLogEntry.timestamp <= until)
    if q:
        pattern = f"%{q}%"
        clauses.append(or_(
            FirewallLogEntry.label.ilike(pattern),
            FirewallLogEntry.source_net.ilike(pattern),
            FirewallLogEntry.destination_net.ilike(pattern),
        ))
    return clauses


async def _cluster_host_ids(db: AsyncSession, cluster_name: str) -> list[uuid.UUID]:
    result = await db.execute(select(OpnsenseHost.id).where(OpnsenseHost.cluster_name == cluster_name))
    return [row[0] for row in result.all()]


@router.get("", response_model=LogSearchResult)
async def search_logs(
    host_id: uuid.UUID | None = None,
    cluster_name: str | None = None,
    q: str = Query(default="", max_length=200),
    action: str | None = None,
    interface: str | None = None,
    protocol: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    src: str = Query(default="", max_length=64),
    dst: str = Query(default="", max_length=64),
    port: int | None = Query(default=None, ge=1, le=65535),
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
):
    clauses = _base_filters(host_id, action, interface, protocol, q, since, until, _ip(src), _ip(dst), port)
    if cluster_name:
        clauses.append(FirewallLogEntry.host_id.in_(await _cluster_host_ids(db, cluster_name)))

    total = await db.scalar(select(func.count()).select_from(FirewallLogEntry).where(*clauses))
    rows = (await db.scalars(
        select(FirewallLogEntry)
        .where(*clauses)
        .order_by(FirewallLogEntry.timestamp.desc(), FirewallLogEntry.id.desc())
        .offset(offset)
        .limit(limit)
    )).all()
    refs = await log_rule_service.resolve(db, list(rows))
    items = [LogEntryRead.model_validate(r).model_copy(update={"rule": refs.get(r.id)}) for r in rows]
    return LogSearchResult(total=total or 0, offset=offset, limit=limit, items=items)


@router.get("/stats", response_model=LogStats)
async def log_stats(
    host_id: uuid.UUID | None = None,
    cluster_name: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    db: AsyncSession = Depends(get_db),
):
    clauses = _base_filters(host_id, None, None, None, "", since, until)
    if cluster_name:
        clauses.append(FirewallLogEntry.host_id.in_(await _cluster_host_ids(db, cluster_name)))

    # action and interface in one pass, then added up (two full passes before)
    pairs = (await db.execute(
        select(FirewallLogEntry.action, FirewallLogEntry.interface, func.count())
        .where(*clauses)
        .group_by(FirewallLogEntry.action, FirewallLogEntry.interface)
    )).all()
    by_action: dict[str | None, int] = {}
    by_interface: dict[str | None, int] = {}
    for action, interface, count in pairs:
        by_action[action] = by_action.get(action, 0) + count
        by_interface[interface] = by_interface.get(interface, 0) + count

    source_count = func.count().label("source_count")
    top_sources_rows = (await db.execute(
        select(FirewallLogEntry.source_net, source_count)
        .where(*clauses, FirewallLogEntry.action.in_(_BLOCKED_ACTIONS), FirewallLogEntry.source_net.is_not(None))
        .group_by(FirewallLogEntry.source_net)
        .order_by(source_count.desc())
        .limit(_TOP_N)
    )).all()

    port_count = func.count().label("port_count")
    top_ports_rows = (await db.execute(
        select(FirewallLogEntry.destination_port, port_count)
        .where(*clauses, FirewallLogEntry.destination_port.is_not(None))
        .group_by(FirewallLogEntry.destination_port)
        .order_by(port_count.desc())
        .limit(_TOP_N)
    )).all()

    return LogStats(
        by_action={(a or "unknown"): c for a, c in by_action.items()},
        by_interface={(i or "unknown"): c for i, c in by_interface.items()},
        top_blocked_sources=[LogStatCount(value=s, count=c) for s, c in top_sources_rows],
        top_destination_ports=[LogStatCount(value=p, count=c) for p, c in top_ports_rows],
    )


@router.get("/filter-options", response_model=LogFilterOptions)
async def filter_options(db: AsyncSession = Depends(get_db)):
    """Distinct action/interface/protocol values from OPNexus's own
    persisted log data — replaces the old live viewer's reliance on
    OPNsense's `logFiltersAction`, since that endpoint only ever reflects
    one host at a time and this feature now searches across all of them."""
    # one pass over the table for all three (it was one full scan each)
    found = (await db.execute(
        select(FirewallLogEntry.action, FirewallLogEntry.interface, FirewallLogEntry.protocol)
        .group_by(FirewallLogEntry.action, FirewallLogEntry.interface, FirewallLogEntry.protocol)
    )).all()
    actions, interfaces, protocols = ({row[i] for row in found if row[i] is not None} for i in range(3))
    return LogFilterOptions(
        actions=sorted(actions), interfaces=sorted(interfaces), protocols=sorted(protocols),
    )
