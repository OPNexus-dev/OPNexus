from datetime import datetime
from typing import Literal
from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response
from sqlalchemy import and_, exists, select, func, or_
from sqlalchemy.orm import aliased
from sqlalchemy.ext.asyncio import AsyncSession
from app import permissions
from app.database import get_db
from app.models.audit import AuditEvent
from app.services import audit_report_service, network_undo_service
from app.services.audit_group_service import SETTLING, Step, settled_result, summarize
from app.services.audit_service import ADMIN_ONLY_DETAILS, PERSONAL_KINDS

router = APIRouter(prefix="/audit", tags=["audit"])

@router.get("")
async def history(request: Request, kind: str | None = None, host_id: str | None = None, entity_id: str | None = None,
                  status: str | None = None, action: str | None = None, actor: str | None = None,
                  before: datetime | None = None, since: datetime | None = None, correlation_id: str | None = Query(default=None, max_length=36),
                  group: Literal["operation"] | None = None,
                  q: str = Query(default="", max_length=200), offset: int = Query(default=0, ge=0),
                  limit: int = Query(default=50, ge=1, le=200), db: AsyncSession = Depends(get_db)):
    clauses = []
    for column, value in [(AuditEvent.kind,kind), (AuditEvent.host_id,host_id), (AuditEvent.entity_id,entity_id),
                          (AuditEvent.status,status if not (group == "operation" and status == "pending") else None), (AuditEvent.action,action), (AuditEvent.actor,actor),
                          (AuditEvent.correlation_id,correlation_id)]:
        if value:
            clauses.append(column == value)
    if before: clauses.append(AuditEvent.created_at <= before)
    if since: clauses.append(AuditEvent.created_at >= since)
    sees_accounts = permissions.has(request, "hosts.accounts")
    if q:
        # The names of firewall accounts and groups are what ``hosts.accounts`` protects everywhere else: without it the search must not find them either (late review L5).
        name_hit = AuditEvent.entity_name.ilike('%'+q+'%') if sees_accounts else and_(AuditEvent.kind.notin_(PERSONAL_KINDS), AuditEvent.entity_name.ilike('%'+q+'%'))
        clauses.append(or_(name_hit, *(c.ilike('%'+q+'%') for c in [AuditEvent.host_name, AuditEvent.actor, AuditEvent.message])))
    if group == "operation":
        if status == "pending":
            # RV21a F-13: "Confirmation pending" lists the roll-outs that still wait, not the ones a later entry of the same object has confirmed or taken back
            later = aliased(AuditEvent)
            clauses.append(and_(AuditEvent.status == "pending", ~exists().where(
                later.kind == AuditEvent.kind, later.entity_id == AuditEvent.entity_id, later.created_at > AuditEvent.created_at,
                later.correlation_id != AuditEvent.correlation_id, later.status.in_(SETTLING),
                or_(later.host_id == AuditEvent.host_id, later.host_id.is_(None), AuditEvent.host_id.is_(None)))))
        return await grouped(db, clauses, offset, limit, sees_accounts)
    total = await db.scalar(select(func.count()).select_from(AuditEvent).where(*clauses))
    rows = (await db.scalars(select(AuditEvent).where(*clauses).order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc()).offset(offset).limit(limit))).all()
    items = [{c.name: getattr(row, c.name) for c in AuditEvent.__table__.columns} for row in rows]
    if not sees_accounts:
        for item in items:
            if item.get("kind") in PERSONAL_KINDS:
                item["entity_name"] = None      # the account or group name needs hosts.accounts, as on /api/fw-accounts
    taken_back = await network_undo_service.undone_at(db, items)             # RV33: a change a later entry took back says so (the Undo button goes away)
    for item in items:
        if str(item["id"]) in taken_back:
            item["undone_at"] = taken_back[str(item["id"])]
    if not full_view(request):
        for item in items:
            if isinstance(item.get("details"), dict) and ADMIN_ONLY_DETAILS in item["details"]:
                item["details"] = {**{k: v for k, v in item["details"].items() if k != ADMIN_ONLY_DETAILS},
                                   ADMIN_ONLY_DETAILS: "redacted"}
    return {"total": total, "offset": offset, "limit": limit, "items": items}


@router.get("/changes")
async def changes(request: Request, since: datetime, until: datetime | None = None, host_id: str | None = Query(default=None, max_length=36),
                  actor: str | None = Query(default=None, max_length=150), kind: str | None = Query(default=None, max_length=32),
                  include_refused: bool = False, format: Literal["json", "csv"] = "json", db: AsyncSession = Depends(get_db)):
    """Change report (R13): every change since a date, one row per operation. Read only; open to every signed-in role, like the
    audit list. Sign-ins and refused attempts are left out unless ``include_refused`` (see audit_report_service)."""
    report = await audit_report_service.change_report(db, since=since, until=until, host_id=host_id, actor=actor, kind=kind,
                                                      include_refused=include_refused, sees_accounts=permissions.has(request, "hosts.accounts"))
    if format == "csv":
        return Response(audit_report_service.to_csv(report), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": 'attachment; filename="opnexus-changes.csv"'})
    return report


async def grouped(db: AsyncSession, clauses: list, offset: int, limit: int, sees_accounts: bool = True) -> dict:
    """One row per operation (``correlation_id``). The filters decide WHICH operations appear (an operation matches when any of its steps does);
    each shown operation is then summarised from ALL its steps, so the result does not depend on the filter. Read only; no details are returned."""
    matching = (select(AuditEvent.correlation_id.label("cid"), func.min(AuditEvent.created_at).label("started"))
                .where(*clauses).group_by(AuditEvent.correlation_id).subquery())
    total = await db.scalar(select(func.count()).select_from(matching))
    ids = (await db.scalars(select(matching.c.cid).order_by(matching.c.started.desc(), matching.c.cid.desc()).offset(offset).limit(limit))).all()
    if not ids:
        return {"total": total, "offset": offset, "limit": limit, "items": []}
    steps = await db.execute(
        select(AuditEvent.correlation_id, AuditEvent.created_at, AuditEvent.actor, AuditEvent.kind, AuditEvent.action, AuditEvent.status,
               AuditEvent.entity_id, AuditEvent.entity_name, AuditEvent.host_id, AuditEvent.host_name, AuditEvent.message,
               AuditEvent.details["comment"].as_string().label("comment"))
        .where(AuditEvent.correlation_id.in_(ids)).order_by(AuditEvent.created_at.asc(), AuditEvent.id.asc()))
    by_operation: dict[str, list[Step]] = {i: [] for i in ids}
    for r in steps:
        by_operation[r.correlation_id].append(Step(r.created_at, r.actor, r.kind, r.action, r.status, r.entity_id,
                                                   r.entity_name if sees_accounts or r.kind not in PERSONAL_KINDS else None, r.host_id, r.host_name, r.message, r.comment))
    items = [summarize(i, by_operation[i]) for i in ids if by_operation[i]]
    await _settle_pending(db, items, by_operation)
    await _mark_taken_back(db, items)
    return {"total": total, "offset": offset, "limit": limit, "items": items}


async def _mark_taken_back(db: AsyncSession, items: list[dict]) -> None:
    """RV35: an operation one of whose finished DNS/DHCP steps a later entry took back carries ``undone_at`` (the newest such time), so the collapsed row can say it too
    (the steps inside carry their own, RV33). Same rule as the step list: an undo that was itself taken back does not count."""
    by_id = {i["correlation_id"]: i for i in items}
    rows = (await db.execute(select(AuditEvent.id, AuditEvent.correlation_id, AuditEvent.kind, AuditEvent.status).where(
        AuditEvent.correlation_id.in_(list(by_id)), AuditEvent.kind.in_(("network", "network_batch")),
        AuditEvent.status.in_(network_undo_service.UNDOABLE_STATUS)))).all()
    if not rows:
        return
    taken_back = await network_undo_service.undone_at(db, [{"id": r.id, "kind": r.kind, "status": r.status} for r in rows])
    for r in rows:
        when = taken_back.get(str(r.id))
        if when is not None and (by_id[r.correlation_id].get("undone_at") is None or when > by_id[r.correlation_id]["undone_at"]):
            by_id[r.correlation_id]["undone_at"] = when


async def _settle_pending(db: AsyncSession, items: list[dict], by_operation: dict[str, list[Step]]) -> None:
    """The roll-out that still says "pending" but whose object was confirmed or taken back by a later operation is shown with that state (RV21a F-13)."""
    open_items = [i for i in items if i["result"] == "pending"]
    entities = {s.entity_id for i in open_items for s in by_operation[i["correlation_id"]] if s.status == "pending" and s.entity_id}
    if not entities:
        return
    since = min(s.created_at for i in open_items for s in by_operation[i["correlation_id"]])
    rows = await db.execute(
        select(AuditEvent.correlation_id, AuditEvent.created_at, AuditEvent.actor, AuditEvent.kind, AuditEvent.action, AuditEvent.status,
               AuditEvent.entity_id, AuditEvent.entity_name, AuditEvent.host_id, AuditEvent.host_name, AuditEvent.message)
        .where(AuditEvent.entity_id.in_(entities), AuditEvent.created_at >= since, AuditEvent.status.in_(("pending", *SETTLING)))
        .order_by(AuditEvent.created_at.asc(), AuditEvent.id.asc()))
    later = [(r.correlation_id, Step(r.created_at, r.actor, r.kind, r.action, r.status, r.entity_id, r.entity_name, r.host_id, r.host_name, r.message)) for r in rows]
    for item in open_items:
        own = by_operation[item["correlation_id"]]
        result = settled_result(own, [step for cid, step in later if cid != item["correlation_id"]])
        if result is not None:
            item["result"] = result


def full_view(request: Request | None) -> bool:
    """Whoever may change the settings (an admin; with a token only one of scope admin) sees the firewall addresses and management
    sources the audit and the rule cleanup keep out of everybody else's view."""
    return permissions.has(request, "settings.write")
