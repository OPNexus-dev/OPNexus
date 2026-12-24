"""Reading side and shared helpers of the rule lifecycle (R22): the on/off switch, the per-rule read shape, the report.

The data itself lives in ``rule_lifecycle`` (models/rule_lifecycle.py) and never touches the rule: nothing here is part of what
goes to a firewall, of the preview hash, of a revision or of the configuration as code. The routes that change it are in
routers/rule_lifecycle.py; the expiry job (R22-3) lives in services/rule_lifecycle_service.py.
"""
import csv
import io
import uuid
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.errors import ErrorCode, api_error
from app.models.governance import GovernanceSettings
from app.models.policy import DeviceGroup
from app.models.rule import FirewallRule
from app.models.rule_lifecycle import PROBLEM_STATES, RuleLifecycle
from app.schemas.rule_lifecycle import LifecycleReport, LifecycleReportItem, RuleLifecycleRead
from app.services.audit_report_service import _cell      # the same protection against spreadsheet formulas as the change report (R13)
from app.singleton import get_or_create

REPORT_FILTERS = ("all", "review_due", "review_overdue", "expiring", "expired", "problem", "no_owner")
CSV_COLUMNS = ["rule", "interface", "action", "targets", "owner", "ticket", "review_on", "reviewed_at", "reviewed_by", "expires_at",
               "auto_disable", "expiry_state", "reason", "rule_id"]


def today() -> date:
    """The date "today" means for review dates: UTC, like every stored time."""
    return datetime.now(timezone.utc).date()


async def governance(db: AsyncSession) -> GovernanceSettings:
    return await get_or_create(db, GovernanceSettings, operators_may_deploy=True)


async def is_enabled(db: AsyncSession) -> bool:
    return bool((await governance(db)).rule_lifecycle_enabled)


async def ensure_enabled(db: AsyncSession) -> GovernanceSettings:
    """The settings row of a switched-on feature; with the feature off every lifecycle route answers 409 (nothing is visible)."""
    row = await governance(db)
    if not row.rule_lifecycle_enabled:
        raise api_error(409, ErrorCode.RULE_LIFECYCLE_DISABLED)
    return row


async def ensure_approver_free(db: AsyncSession, rule: FirewallRule) -> None:
    """B5 (docs/DESIGN-CAPACITY-LIFECYCLE.md): an automatic switch-off puts a write on a timetable. With the approval duty on for a firewall
    of the rule, only a caller who may roll out WITHOUT a request may set, move or remove it (403 RULE_EXPIRY_NEEDS_APPROVER). A read-only
    question to the gate (``ensure_free_to_deploy``); the routes never ``enforce`` anything, the job is never asked at all."""
    from app.services import approval_gate     # lazily: the gate imports half of the application
    if not await approval_gate.ensure_free_to_deploy("rules.deploy", db, rule):
        raise api_error(403, ErrorCode.RULE_EXPIRY_NEEDS_APPROVER)


def to_read(rule_id: uuid.UUID, row: RuleLifecycle | None) -> RuleLifecycleRead:
    """The API shape; a rule without lifecycle data reads as all empty (``updated_at`` None is the version mark of "nothing yet")."""
    if row is None:
        return RuleLifecycleRead(rule_id=rule_id)
    return RuleLifecycleRead(
        rule_id=rule_id, owner=row.owner, ticket=row.ticket, review_on=row.review_on, reviewed_at=row.reviewed_at, reviewed_by=row.reviewed_by,
        expires_at=row.expires_at, auto_disable=bool(row.auto_disable), expiry_state=row.expiry_state or "none", expiry_next_try=row.expiry_next_try,
        expiry_detail=row.expiry_detail, updated_at=row.updated_at, updated_by=row.updated_by or None)


async def read_map(db: AsyncSession, rule_ids: list[uuid.UUID] | None = None) -> dict[uuid.UUID, RuleLifecycleRead]:
    """``RuleRead.lifecycle`` for the given rules (all when None): empty while the feature is off, so the API answers are exactly
    those of a version without it; rules without a row are not in the map."""
    if not await is_enabled(db):
        return {}
    query = select(RuleLifecycle)
    if rule_ids is not None:
        query = query.where(RuleLifecycle.rule_id.in_(rule_ids))
    return {row.rule_id: to_read(row.rule_id, row) for row in (await db.scalars(query)).all()}


async def read_one(db: AsyncSession, rule_id: uuid.UUID) -> RuleLifecycleRead | None:
    return (await read_map(db, [rule_id])).get(rule_id)


def review_state(review_on: date | None, warn_days: int, on: date) -> str:
    if review_on is None:
        return "none"
    if review_on < on:
        return "overdue"
    return "due" if review_on <= on + timedelta(days=warn_days) else "ok"


def _item(rule: FirewallRule, row: RuleLifecycle | None, gov: GovernanceSettings, on: date, now: datetime) -> LifecycleReportItem:
    expires = row.expires_at if row else None
    detail = (row.expiry_detail or {}) if row else {}
    warn = timedelta(days=gov.rule_expiry_warn_days)
    return LifecycleReportItem(
        rule_id=rule.id, description=rule.description, interface=rule.interface, action=rule.action, enabled=rule.enabled,
        targets=sorted([h.name for h in rule.targets] + [g.name for g in rule.groups], key=str.lower),
        owner=row.owner if row else None, ticket=row.ticket if row else None, review_on=row.review_on if row else None,
        reviewed_at=row.reviewed_at if row else None, reviewed_by=row.reviewed_by if row else None, expires_at=expires,
        auto_disable=bool(row.auto_disable) if row else False, expiry_state=(row.expiry_state or "none") if row else "none",
        reason=detail.get("code") if isinstance(detail, dict) else None,
        review_state=review_state(row.review_on if row else None, gov.rule_review_warn_days, on),
        expiring=expires is not None and now < expires <= now + warn, expired=expires is not None and expires <= now,
        updated_at=row.updated_at if row else None)


_MATCH = {
    "all": lambda i: True,
    "review_due": lambda i: i.review_state in ("due", "overdue"),
    "review_overdue": lambda i: i.review_state == "overdue",
    "expiring": lambda i: i.expiring,
    "expired": lambda i: i.expired,
    "problem": lambda i: i.expiry_state in PROBLEM_STATES or (i.expiry_state == "done" and i.reason == "disabled_host"),
    "no_owner": lambda i: not i.owner,
}


async def report(db: AsyncSession, filter_: str = "all", group_id: uuid.UUID | None = None) -> LifecycleReport:
    """Every central rule with its lifecycle data, narrowed by ``filter_``, soonest review date first (read only). ``group_id`` (a scheduled report, 1.47 A-8):
    only the rules that reach at least one firewall of that device group (as a target or through a group)."""
    gov = await ensure_enabled(db)
    rules = (await db.scalars(select(FirewallRule).options(
        selectinload(FirewallRule.targets), selectinload(FirewallRule.groups).selectinload(DeviceGroup.hosts), selectinload(FirewallRule.lifecycle)))).unique().all()
    if group_id is not None:
        group = await db.get(DeviceGroup, group_id, options=[selectinload(DeviceGroup.hosts)])
        members = {h.id for h in group.hosts} if group is not None else set()
        rules = [r for r in rules if any(h.id in members for h in r.targets) or any(h.id in members for g in r.groups for h in g.hosts)]
    on, now = today(), datetime.now(timezone.utc)
    everything = [_item(rule, rule.lifecycle, gov, on, now) for rule in rules]
    everything.sort(key=lambda i: (i.review_on is None, i.review_on or date.max, i.description.lower(), str(i.rule_id)))
    items = [i for i in everything if _MATCH[filter_](i)]
    return LifecycleReport(filter=filter_, generated_at=now, total=len(items), items=items,
                           counts={name: sum(1 for i in everything if match(i)) for name, match in _MATCH.items()})


def to_csv(rep: LifecycleReport) -> str:
    """UTF-8 with a byte order mark (so Excel reads umlauts), comma separated, every cell safe against formula injection."""
    out = io.StringIO()
    out.write("﻿")
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(CSV_COLUMNS)
    for i in rep.items:
        writer.writerow([_cell(v) for v in (
            i.description, i.interface, i.action, "; ".join(i.targets), i.owner, i.ticket, i.review_on, i.reviewed_at, i.reviewed_by,
            i.expires_at, "yes" if i.auto_disable else "no", i.expiry_state, i.reason, i.rule_id)])
    return out.getvalue()
