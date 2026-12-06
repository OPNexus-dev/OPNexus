"""Rule lifecycle (R22): owner, ticket, review date and expiry of a central filter rule, and the report "recertification due".

    GET   /rules/lifecycle                          policy.read        report as JSON or CSV (declared before /{rule_id}/...)
    GET   /rules/{id}/lifecycle                     policy.read        one rule, with the state of its expiry
    PUT   /rules/{id}/lifecycle                     policy.write       owner, ticket, review date (version mark: expected_updated_at)
    POST  /rules/{id}/lifecycle/clear               policy.write       remove everything (an automatic expiry also needs policy.deploy)
    PUT   /rules/{id}/lifecycle/expiry              policy.deploy      set / move / remove the expiry and its automatic switch-off
    POST  /rules/{id}/lifecycle/recertify           policy.recertify   "looked at, still needed": reviewed_at/by, next review date
    POST  /rules/{id}/lifecycle/retry-expiry        policy.deploy      a skipped or failed automatic expiry is due again at once

With the feature off (Settings > Separation of duties) every route answers 409 RULE_LIFECYCLE_DISABLED. The data is its own table
(models/rule_lifecycle.py) with its own version mark: a change here neither touches ``firewall_rules.updated_at`` (an editor of
the draft gets no conflict) nor needs the rule to be editable (it can be changed while a deployment waits for confirmation).
The expiry job (switching a rule off) is services/rule_lifecycle_service.py; this module only stores what a person decided.
"""
import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Body, Depends, Query, Request, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app import permissions
from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.policy import DeviceGroup
from app.models.rule import FirewallRule
from app.models.rule_lifecycle import ACTIVE_STATES, RuleLifecycle
from app.models.user import AdminUser
from app.routers.auth import current_user
from app.schemas.rule_lifecycle import (MIN_EXPIRY_LEAD, ExpiryUpdate, LifecycleReport, LifecycleUpdate, RecertifyRequest,
                                        ReportFilter, RuleLifecycleRead, VersionedRequest)
from app.services import audit_service, edit_version, rule_lifecycle_store as store

router = APIRouter(prefix="/rules", tags=["rule-lifecycle"])


@router.get("/lifecycle", response_model=LifecycleReport)
async def lifecycle_report(filter: ReportFilter = "all", format: Literal["json", "csv"] = Query(default="json"), db: AsyncSession = Depends(get_db)):
    """The report "recertification due": all central rules (or those matching ``filter``) with owner, ticket, review date and expiry."""
    report = await store.report(db, filter)
    if format == "csv":
        return Response(store.to_csv(report), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": 'attachment; filename="opnexus-rule-lifecycle.csv"'})
    return report


async def _locked(db: AsyncSession, rule_id: uuid.UUID) -> tuple[FirewallRule, RuleLifecycle | None]:
    """The rule (404 when there is none) and its lifecycle row, both locked: two changes of the same rule run one after the other,
    so the second one sees the first one's version mark. Not the policy lock: a deployment under way does not hold this up."""
    # The targets are loaded with the rule: the approval check (R18, B5) asks which firewalls a deploy of it would write to.
    rule = (await db.execute(select(FirewallRule).where(FirewallRule.id == rule_id).options(
        selectinload(FirewallRule.targets), selectinload(FirewallRule.groups).selectinload(DeviceGroup.hosts)).with_for_update(key_share=True))).scalar_one_or_none()
    if rule is None:
        raise api_error(404, ErrorCode.REGEL_NICHT_GEFUNDEN)
    row = (await db.execute(select(RuleLifecycle).where(RuleLifecycle.rule_id == rule_id).with_for_update())).scalar_one_or_none()
    return rule, row


def _actor(user: AdminUser) -> str:
    return ((audit_service.context.get() or {}).get("actor") or user.username)[:150]


def _check_version(row: RuleLifecycle | None, expected: datetime | None) -> None:
    """``expected`` is the ``updated_at`` that was read (None: there was nothing). Anything else is somebody's change in the meantime."""
    current = row.updated_at if row is not None else None
    if expected == current:
        return
    if row is None:
        raise edit_version.conflict()
    raise api_error(409, ErrorCode.RULE_LIFECYCLE_CHANGED, by=row.updated_by or "?", at=row.updated_at.isoformat())


def _stamp(value) -> str | None:
    return value.isoformat() if value is not None and hasattr(value, "isoformat") else value


def _audit(db: AsyncSession, rule: FirewallRule, action: str, details: dict) -> None:
    db.add(audit_service.make_event(kind="rule_lifecycle", action=action, status="success", entity_id=str(rule.id),
                                    entity_name=rule.description, details=details))


def _touch(row: RuleLifecycle, actor: str) -> None:
    row.updated_at, row.updated_by = datetime.now(timezone.utc), actor


def _new_row(rule_id: uuid.UUID, actor: str) -> RuleLifecycle:
    return RuleLifecycle(rule_id=rule_id, auto_disable=False, expiry_state="none", expiry_attempts=0,
                         updated_at=datetime.now(timezone.utc), updated_by=actor)


@router.get("/{rule_id}/lifecycle", response_model=RuleLifecycleRead)
async def read_lifecycle(rule_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    await store.ensure_enabled(db)
    if await db.get(FirewallRule, rule_id) is None:
        raise api_error(404, ErrorCode.REGEL_NICHT_GEFUNDEN)
    return store.to_read(rule_id, await db.get(RuleLifecycle, rule_id))


@router.put("/{rule_id}/lifecycle", response_model=RuleLifecycleRead)
async def update_lifecycle(rule_id: uuid.UUID, payload: LifecycleUpdate, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    """Owner, ticket and review date; the expiry has its own route (it needs the right to deploy)."""
    await store.ensure_enabled(db)
    rule, row = await _locked(db, rule_id)
    _check_version(row, payload.expected_updated_at)
    wanted = {"owner": payload.owner, "ticket": payload.ticket, "review_on": payload.review_on}
    changes = {field: {"old": _stamp(getattr(row, field, None)), "new": _stamp(value)}
               for field, value in wanted.items() if value != (getattr(row, field) if row is not None else None)}
    if "review_on" in changes and payload.review_on is not None and payload.review_on < store.today():
        raise api_error(422, ErrorCode.RULE_REVIEW_IN_PAST)       # a date left as it is may be overdue: only a NEW date must not lie in the past
    if not changes:
        return store.to_read(rule_id, row)
    actor = _actor(user)
    if row is None:
        row = _new_row(rule_id, actor)
        db.add(row)
    for field in changes:
        setattr(row, field, wanted[field])
    _touch(row, actor)
    _audit(db, rule, "update", {"changes": changes})
    await db.commit()
    return store.to_read(rule_id, row)


@router.post("/{rule_id}/lifecycle/clear", response_model=RuleLifecycleRead)
async def clear_lifecycle(request: Request, rule_id: uuid.UUID, payload: VersionedRequest | None = Body(default=None), db: AsyncSession = Depends(get_db),
                          user: AdminUser = Depends(current_user)):
    """Forgets owner, ticket, review date, expiry and review history of the rule. An automatic expiry is a decision about the
    firewall, so removing it needs the right to deploy like setting it did (a route cannot ask for two rights: asked here)."""
    await store.ensure_enabled(db)
    rule, row = await _locked(db, rule_id)
    if payload is not None and payload.expected_updated_at is not None:
        _check_version(row, payload.expected_updated_at)
    if row is None:
        return store.to_read(rule_id, None)
    if row.expiry_state in ACTIVE_STATES:
        raise api_error(409, ErrorCode.RULE_EXPIRY_RUNNING)
    if row.auto_disable and row.expires_at is not None and not permissions.has(request, "policy.deploy"):
        # The same answers the route table gives for a deploy-tier route (auth_middleware._role_denial).
        if user.role == "operator":
            raise api_error(403, ErrorCode.DEPLOY_NEEDS_ADMIN)
        raise api_error(403, ErrorCode.PERMISSION_MISSING, permission="policy.deploy")
    if row.auto_disable and row.expires_at is not None:
        await store.ensure_approver_free(db, rule)
    before = store.to_read(rule_id, row)
    await db.delete(row)
    _audit(db, rule, "update", {"cleared": True, "changes": {k: {"old": _stamp(v), "new": None} for k, v in before.model_dump(
        include={"owner", "ticket", "review_on", "expires_at"}).items() if v is not None}})
    await db.commit()
    return store.to_read(rule_id, None)


@router.put("/{rule_id}/lifecycle/expiry", response_model=RuleLifecycleRead)
async def set_expiry(rule_id: uuid.UUID, payload: ExpiryUpdate, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    """Sets, moves or removes (``expires_at`` null) the expiry. With ``auto_disable`` the rule is switched off through the normal
    deploy path when it expires (R22-3); without, the expiry is a reminder in the report and the notifications."""
    await store.ensure_enabled(db)
    rule, row = await _locked(db, rule_id)
    _check_version(row, payload.expected_updated_at)
    if row is not None and row.expiry_state in ACTIVE_STATES:
        raise api_error(409, ErrorCode.RULE_EXPIRY_RUNNING)
    if row is not None and row.expires_at == payload.expires_at and bool(row.auto_disable) == payload.auto_disable:
        return store.to_read(rule_id, row)
    if payload.expires_at is not None and payload.expires_at < datetime.now(timezone.utc) + MIN_EXPIRY_LEAD:
        raise api_error(422, ErrorCode.RULE_EXPIRY_IN_PAST)
    if payload.auto_disable or (row is not None and row.auto_disable):
        await store.ensure_approver_free(db, rule)              # B5: no timetable for a write nobody approved
    actor = _actor(user)
    old = {"expires_at": _stamp(row.expires_at) if row else None, "auto_disable": bool(row.auto_disable) if row else False}
    if row is None:
        row = _new_row(rule_id, actor)
        db.add(row)
    row.expires_at, row.auto_disable = payload.expires_at, payload.auto_disable
    automatic = payload.auto_disable and payload.expires_at is not None
    # A new date starts the state machine over. The first attempt is due at the expiry itself (never earlier).
    row.expiry_state = "scheduled" if automatic else "none"
    row.expiry_since, row.expiry_attempts, row.expiry_detail = None, 0, None
    row.expiry_next_try = payload.expires_at if automatic else None
    _touch(row, actor)
    _audit(db, rule, "expiry_update", {"old": old, "new": {"expires_at": _stamp(payload.expires_at), "auto_disable": payload.auto_disable}})
    await db.commit()
    return store.to_read(rule_id, row)


@router.post("/{rule_id}/lifecycle/recertify", response_model=RuleLifecycleRead)
async def recertify(rule_id: uuid.UUID, payload: RecertifyRequest | None = Body(default=None), db: AsyncSession = Depends(get_db),
                    user: AdminUser = Depends(current_user)):
    """"I looked at this rule, it is still needed": records who and when, and moves the review date forward by the interval of the
    settings (or to the given date)."""
    payload = payload or RecertifyRequest()
    gov = await store.ensure_enabled(db)
    rule, row = await _locked(db, rule_id)
    if payload.expected_updated_at is not None:
        _check_version(row, payload.expected_updated_at)
    if payload.review_on is not None and payload.review_on < store.today():
        raise api_error(422, ErrorCode.RULE_REVIEW_IN_PAST)
    review_on = payload.review_on or store.today() + timedelta(days=gov.rule_review_interval_days)
    actor = _actor(user)
    previous = row.review_on if row is not None else None
    if row is None:
        row = _new_row(rule_id, actor)
        db.add(row)
    row.reviewed_at, row.reviewed_by, row.review_on = datetime.now(timezone.utc), actor, review_on
    _touch(row, actor)
    _audit(db, rule, "recertify", {"review_on": _stamp(review_on), "previous_review_on": _stamp(previous), "comment": payload.comment})
    await db.commit()
    return store.to_read(rule_id, row)


@router.post("/{rule_id}/lifecycle/retry-expiry", response_model=RuleLifecycleRead)
async def retry_expiry(rule_id: uuid.UUID, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    """A skipped or failed automatic expiry becomes due again at once (the job picks it up with its next run)."""
    await store.ensure_enabled(db)
    rule, row = await _locked(db, rule_id)
    if row is None or row.expiry_state not in ("failed", "skipped") or not row.auto_disable or row.expires_at is None:
        raise api_error(409, ErrorCode.RULE_EXPIRY_NOT_RETRYABLE)
    await store.ensure_approver_free(db, rule)                  # B5: "try again" puts the same write on the timetable as setting the expiry did
    previous = row.expiry_state
    now = datetime.now(timezone.utc)
    # ``expiry_since`` = now: the 24 hours of trying count from this person's decision, and the job does not judge the age of the date
    # any more (an expiry that failed days ago is not "missed" because the person asked for it only now).
    row.expiry_state, row.expiry_since, row.expiry_attempts, row.expiry_detail = "scheduled", now, 0, None
    row.expiry_next_try = now
    _touch(row, _actor(user))
    _audit(db, rule, "expiry_update", {"retry": True, "previous_state": previous, "expires_at": _stamp(row.expires_at)})
    await db.commit()
    return store.to_read(rule_id, row)
