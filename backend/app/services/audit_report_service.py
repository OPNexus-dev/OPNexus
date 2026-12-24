"""Change report: every change since a date, one row per operation (read only, R13).

Built on the audit trail and its grouping (``audit_group_service``): nothing is written and ``audit_events`` stays append-only.
The report answers "what was changed since <date>, by whom, where, with what result?" and is meant for a person who has to
confirm it (a reviewer, a boss, a customer). It therefore differs from the audit list in three ways:

* sign-in and sign-out are not changes and are left out (changing a password or the 2FA setup stays in);
* attempts that were refused (``rejected``: the request failed validation; ``denied``: the account lacked the right) changed
  nothing and are left out unless ``include_refused`` is set. An operation whose state is unclear (``interrupted``, ``error``,
  ``revert_failed``) stays in on purpose: an auditor must see it;
* the number of operations is capped; a report that was cut says so (``truncated``), it never silently shows less.
"""
import csv
import io
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditEvent
from app.services.audit_group_service import Step, summarize
from app.services.audit_service import PERSONAL_KINDS

MAX_OPERATIONS = 5000
# Operations that do not change anything even though the middleware records them as writes.
NOT_A_CHANGE = {("auth", "login"), ("auth", "logout")}
# Results of attempts that were turned away: nothing happened.
REFUSED = {"rejected", "denied", "awaiting_approval"}
_CHUNK = 1000  # ids per IN (...) query, far below the driver's parameter limit

CSV_COLUMNS = ["started_at", "ended_at", "actor", "kind", "action", "object", "objects", "firewalls", "result", "comment", "message", "steps", "operation_id"]
# A spreadsheet runs a cell that starts with one of these as a formula; a name or comment typed by a user must not.
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def _matching(since: datetime | None, until: datetime | None, host_id: str | None, actor: str | None, kind: str | None, host_ids: list[str] | None = None) -> list:
    clauses = []
    if host_ids is not None:
        clauses.append(AuditEvent.host_id.in_(host_ids))     # the firewalls of a device group (a scheduled report, 1.47 A-8); an empty list matches nothing
    if since:
        clauses.append(AuditEvent.created_at >= since)
    if until:
        clauses.append(AuditEvent.created_at <= until)
    for column, value in ((AuditEvent.host_id, host_id), (AuditEvent.actor, actor), (AuditEvent.kind, kind)):
        if value:
            clauses.append(column == value)
    return clauses


async def change_report(db: AsyncSession, *, since: datetime | None, until: datetime | None = None, host_id: str | None = None,
                        actor: str | None = None, kind: str | None = None, include_refused: bool = False, host_ids: list[str] | None = None, sees_accounts: bool = True) -> dict:
    """Operations (newest first) with at least one step that matches the filters; each is summarised from ALL its steps."""
    clauses = _matching(since, until, host_id, actor, kind, host_ids)
    matching = (select(AuditEvent.correlation_id.label("cid"), func.min(AuditEvent.created_at).label("started"))
                .where(*clauses).group_by(AuditEvent.correlation_id).subquery())
    # One more than the cap tells "exactly the cap" from "cut".
    ids = (await db.scalars(select(matching.c.cid).order_by(matching.c.started.desc(), matching.c.cid.desc())
                            .limit(MAX_OPERATIONS + 1))).all()
    truncated = len(ids) > MAX_OPERATIONS
    ids = ids[:MAX_OPERATIONS]

    steps: dict[str, list[Step]] = {i: [] for i in ids}
    for start in range(0, len(ids), _CHUNK):
        rows = await db.execute(
            select(AuditEvent.correlation_id, AuditEvent.created_at, AuditEvent.actor, AuditEvent.kind, AuditEvent.action, AuditEvent.status,
                   AuditEvent.entity_id, AuditEvent.entity_name, AuditEvent.host_id, AuditEvent.host_name, AuditEvent.message,
                   AuditEvent.details["comment"].as_string().label("comment"))
            .where(AuditEvent.correlation_id.in_(ids[start:start + _CHUNK])).order_by(AuditEvent.created_at.asc(), AuditEvent.id.asc()))
        for r in rows:
            steps[r.correlation_id].append(Step(r.created_at, r.actor, r.kind, r.action, r.status, r.entity_id,
                                                r.entity_name if sees_accounts or r.kind not in PERSONAL_KINDS else None, r.host_id, r.host_name, r.message, r.comment))

    items = []
    skipped = {"not_a_change": 0, "refused": 0}
    for cid in ids:
        if not steps[cid]:
            continue
        summary = summarize(cid, steps[cid])
        if (summary["kind"], summary["action"]) in NOT_A_CHANGE:
            skipped["not_a_change"] += 1
        elif summary["result"] in REFUSED and not include_refused:
            skipped["refused"] += 1
        else:
            items.append(summary)
    return {"since": since, "until": until, "total": len(items), "truncated": truncated, "max_operations": MAX_OPERATIONS,
            "skipped": skipped, "items": items}


def _cell(value) -> str:
    text = "" if value is None else value.isoformat() if isinstance(value, datetime) else str(value)
    text = text.replace("\x00", "")
    return "'" + text if text.startswith(_FORMULA_START) else text


def to_csv(report: dict) -> str:
    """UTF-8 with a byte order mark (so Excel reads umlauts), comma separated, every cell safe against formula injection."""
    out = io.StringIO()
    out.write("﻿")
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(CSV_COLUMNS)
    for op in report["items"]:
        writer.writerow([_cell(v) for v in (
            op["started_at"], op["ended_at"], op["actor"], op["kind"], op["action"], op["entity_name"], op["entities"],
            "; ".join(h["name"] or h["id"] or "" for h in op["hosts"]), op["result"], op["comment"], op["message"], op["steps"], op["correlation_id"])])
    return out.getvalue()
