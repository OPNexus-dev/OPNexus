"""Approval requests (R18, DESIGN-APPROVAL 8.1): list, look at, ask, withdraw, reject, approve.

    GET  /approvals                  approvals.read     the list (what the caller may read: the read right of the area of each call)
    GET  /approvals/summary          approvals.read     counters for the navigation and the labels of the buttons
    GET  /approvals/{id}             approvals.read     the request, what it would change NOW, whether it is outdated, whether the caller may decide
    POST /approvals                  approvals.request  ask for an approval of a call of the register (API tokens may ask)
    POST /approvals/{id}/withdraw    approvals.request  only the requester
    POST /approvals/{id}/approve     approvals.decide   session only: approve AND roll out (the response carries the result)
    POST /approvals/{id}/reject      approvals.decide   session only: a comment is required

Whether somebody may decide, and everything that decides a request, is in services/approval_service.py.
"""
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.approval import ApprovalItem, ApprovalRequest
from app.models.user import AdminUser
from app.routers.auth import current_user, session_cookie_name, session_token
from app.schemas.approval import (ApprovalCreate, ApprovalDecide, ApprovalDecision, ApprovalDetail, ApprovalItemRead, ApprovalRead,
                                  ApprovalReject, ApprovalSummary)
from app.services import approval_policy, approval_registry as registry, approval_service as service, fw_account_live

router = APIRouter(prefix="/approvals", tags=["approvals"])

LIST_LIMIT = 500


def _held(request: Request) -> frozenset[str]:
    return getattr(request.state, "permissions", frozenset())


def _read(row: ApprovalRequest, items, result: dict | None = None) -> ApprovalRead:
    return ApprovalRead(
        id=str(row.id), status=row.status, route_key=row.route_key, call_method=row.call_method, call_path=row.call_path,
        host_ids=list(row.host_ids or []), summary=row.summary or {}, comment=row.comment or "",
        requested_by_id=str(row.requested_by_id) if row.requested_by_id else None, requested_by_name=row.requested_by_name,
        requested_via_token=row.requested_via_token_id is not None, requested_at=row.requested_at, expires_at=row.expires_at,
        decided_by_name=row.decided_by_name, decided_at=row.decided_at, decision_comment=row.decision_comment,
        self_approved=bool(row.self_approved), close_reason=row.close_reason, result=(row.result or {}) if result is None else result,
        items=[ApprovalItemRead(position=i.position, object_kind=i.object_kind, object_id=i.object_id,
                                action=i.action, host_id=str(i.host_id) if i.host_id else None, active=i.active) for i in items])


async def _items_by_request(db: AsyncSession, rows) -> dict[uuid.UUID, list[ApprovalItem]]:
    out: dict[uuid.UUID, list[ApprovalItem]] = {r.id: [] for r in rows}
    if out:
        for item in (await db.scalars(select(ApprovalItem).where(ApprovalItem.request_id.in_(list(out))).order_by(ApprovalItem.position))).all():
            out[item.request_id].append(item)
    return out


async def _visible(db: AsyncSession, approval_id: uuid.UUID, held) -> ApprovalRequest:
    """The request, or 404 (also for one whose area the caller may not read: the existence of it is not told)."""
    row = await db.get(ApprovalRequest, approval_id)
    if row is None or not service.can_read(row, held):
        raise api_error(404, ErrorCode.APPROVAL_NOT_FOUND)
    return row


@router.get("", response_model=list[ApprovalRead])
async def list_requests(request: Request, status: str | None = Query(default=None, max_length=16), mine: bool = False,
                        object_kind: str | None = Query(default=None, max_length=32), object_id: str | None = Query(default=None, max_length=64),
                        limit: int = Query(default=100, ge=1, le=LIST_LIMIT),
                        db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    query = select(ApprovalRequest).where(ApprovalRequest.route_key.in_(service.readable_route_keys(_held(request))))
    if status:
        query = query.where(ApprovalRequest.status == status)
    if mine:
        query = query.where(ApprovalRequest.requested_by_id == user.id)
    if object_kind or object_id:
        match = select(ApprovalItem.request_id)
        if object_kind:
            match = match.where(ApprovalItem.object_kind == object_kind)
        if object_id:
            match = match.where(ApprovalItem.object_id == object_id)
        query = query.where(ApprovalRequest.id.in_(match))
    rows = (await db.scalars(query.order_by(ApprovalRequest.requested_at.desc()).limit(limit))).all()
    items = await _items_by_request(db, rows)
    # RV21a C2: an executed request whose confirmation window was still open is read as current as the detail (taken back automatically is not "rolled out")
    return [_read(row, items[row.id], await service.settled_result(db, row)) for row in rows]


@router.get("/summary", response_model=ApprovalSummary)
async def summary(request: Request, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    held = _held(request)
    settings = await approval_policy.read_settings(db)
    on = await approval_policy.duty_active(db, settings)     # "selected" without a firewall requires nothing: not on
    mode = settings.mode if settings is not None else "off"
    exempt = bool(on and settings.applies_to == "non_approvers" and approval_policy.holds_decide(held))
    empty = ApprovalSummary(enabled=on, mode=mode, applies_to=settings.applies_to if settings is not None else "everyone", exempt=exempt,
                            host_ids=[], open=0, waiting_for_me=0, mine_open=0)
    if not on:
        return empty
    if mode == "selected":
        empty.host_ids = [str(h) for h in await approval_policy.expanded_host_ids(db, await approval_policy.selected_host_ids(db))]
    empty.areas = approval_policy.areas_under_duty(settings)
    visible = ApprovalRequest.route_key.in_(service.readable_route_keys(held))
    opened = (ApprovalRequest.status == "open", visible)
    empty.open = await db.scalar(select(func.count()).select_from(ApprovalRequest).where(*opened)) or 0
    empty.mine_open = await db.scalar(select(func.count()).select_from(ApprovalRequest).where(*opened, ApprovalRequest.requested_by_id == user.id)) or 0
    if approval_policy.holds_decide(held):
        # What the caller could decide: the call's own right is held, the request is somebody else's (or the single-approver exception applies)
        keys = [r.key for r in registry.ROUTES if service.decide_permission(r) in held and service.may_read(r, held)]
        own = ApprovalRequest.requested_by_id != user.id
        if settings.allow_self_approval and set(await approval_policy.approver_account_ids(db)) <= {user.id}:
            own = ApprovalRequest.id.is_not(None)
        empty.waiting_for_me = await db.scalar(select(func.count()).select_from(ApprovalRequest).where(
            ApprovalRequest.status == "open", ApprovalRequest.route_key.in_(keys), ApprovalRequest.expires_at > datetime.now(timezone.utc), own)) or 0
    return empty


@router.get("/{approval_id}", response_model=ApprovalDetail)
async def detail(approval_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    held = _held(request)
    row = await _visible(db, approval_id, held)
    base = _read(row, await service.items_of(db, row)).model_dump()
    base["result"] = await service.settled_result(db, row)
    about_accounts = getattr(registry.BY_KEY.get(row.route_key), "kind", None) in registry.ACCOUNT_KINDS
    sees_accounts = registry.ACCOUNT_VIEW_PERMISSION in held        # RV2-3: the field tables of accounts are personal data
    sees_personal = registry.PERSONAL_PERMISSION in held            # RV3-B1: the e-mail address and the note need the right /accounts needs for them
    out = ApprovalDetail(**base, call_query=row.call_query or {}, call_body=row.call_body,
                         preview=registry.strip_account_changes(row.preview or {}) if about_accounts and not sees_accounts else (row.preview or {}))
    if row.status == "open":
        live = await service.live_view(db, row, account_changes=sees_accounts)
        out.live_preview, out.live_error, out.stale, out.hierarchy_order = live["live_preview"], live["live_error"], live["stale"], live["hierarchy_order"]
    else:
        out.stale = row.status == "stale"
    if about_accounts and sees_accounts and not sees_personal:
        out.preview, out.live_preview = registry.hide_personal_changes(out.preview), registry.hide_personal_changes(out.live_preview)
    if about_accounts and sees_accounts:
        shown = {**registry.account_changes_shown(out.preview), **registry.account_changes_shown(out.live_preview)}
        for host_id, (host_name, count) in shown.items():                 # who looked at the accounts of which firewall: the firewall and the number of rows, never a value
            await fw_account_live.audit_view("approval_changes_view", SimpleNamespace(id=host_id, name=host_name), count)
    problem = await service.decide_problem(db, row, user, held, await approval_policy.read_settings(db))
    if problem is None and out.stale:
        problem = ("stale", None)
    out.can_decide, out.cannot_decide, out.missing_permission = problem is None, problem[0] if problem else None, problem[1] if problem else None
    out.can_withdraw = row.status == "open" and row.requested_by_id == user.id and "approvals.request" in held
    out.object_gone = await service.object_gone(db, row)
    return out


@router.post("", response_model=ApprovalRead, status_code=201)
async def create_request(payload: ApprovalCreate, request: Request, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    token = getattr(request.state, "api_token", None)
    row = await service.create(db, user=user, held=_held(request), token_id=token.id if token is not None else None,
                               token_name=token.name if token is not None else None, method=payload.call.method, path=payload.call.path,
                               query=payload.call.query, body=payload.call.body, comment=payload.comment)
    return _read(row, await service.items_of(db, row))


@router.post("/{approval_id}/withdraw", response_model=ApprovalRead)
async def withdraw(approval_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    row = await service.withdraw(db, approval_id, user, _held(request))
    return _read(row, await service.items_of(db, row))


@router.post("/{approval_id}/reject", response_model=ApprovalRead)
async def reject(approval_id: uuid.UUID, payload: ApprovalReject, request: Request, db: AsyncSession = Depends(get_db),
                 user: AdminUser = Depends(current_user)):
    row = await service.reject(db, approval_id, user, _held(request), payload.comment)
    return _read(row, await service.items_of(db, row))


@router.post("/{approval_id}/approve", response_model=ApprovalDecision)
async def approve(approval_id: uuid.UUID, request: Request, payload: ApprovalDecide | None = None, db: AsyncSession = Depends(get_db),
                  user: AdminUser = Depends(current_user)):
    payload = payload or ApprovalDecide()
    token = session_token(request)
    row, result = await service.approve(
        db, approval_id, user, _held(request), app=request.app, cookie=f"{session_cookie_name()}={token}" if token else "",
        comment=payload.comment, acknowledge_management=payload.acknowledge_management_risk,
        acknowledge_network=payload.acknowledge_network_risk, api_token=getattr(request.state, "api_token", None) is not None)
    async with service.SessionLocal() as fresh:   # the request row as the call left it
        row = await fresh.get(ApprovalRequest, row.id)
        return ApprovalDecision(request=_read(row, await service.items_of(fresh, row)), result=result)
