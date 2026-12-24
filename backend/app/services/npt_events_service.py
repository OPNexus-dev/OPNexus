"""What happened to an NPTv6 rule on its firewalls, read from the audit trail (1.47 UI acceptance U25/U27).

The deployment row of a rule that was rolled out for the first time is deleted when the roll-out is taken back (nothing is left on the firewall to describe),
so the card of the rule only showed "Changes pending" again. The audit trail keeps the fact: the history of the rule lists it, and the card says
"taken back automatically" until the next roll-out. Read-only; no details of the events leave here (only time, who, what, firewall and the plain message).
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditEvent

# What a person reads as one step: the state a firewall's deployment reached. The other entries are bookkeeping of the same step: "requested" announces a roll-back,
# "accepted" is the HTTP call of the roll-out, a roll-back entry that still says "pending" is the row before it changed.
_SHOWN = {"deploy": ("pending", "success", "error"), "confirm": ("success",), "rollback": ("reverted", "removed", "revert_failed")}
_BACK = ("reverted", "removed")
WINDOW = timedelta(days=60)


async def events(db: AsyncSession, rule_id: uuid.UUID, limit: int = 40) -> list[dict]:
    rows = (await db.scalars(
        select(AuditEvent).where(AuditEvent.kind == "npt", AuditEvent.entity_id == str(rule_id), AuditEvent.action.in_(tuple(_SHOWN)), AuditEvent.status.in_(tuple({s for v in _SHOWN.values() for s in v})))
        .order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc()).limit(limit * 3))).all()
    rows = [r for r in rows if r.status in _SHOWN[r.action]][:limit]
    return [{"id": str(r.id), "created_at": r.created_at, "actor": r.actor, "action": r.action, "status": r.status, "host_name": r.host_name, "message": r.message} for r in rows]


async def rolled_back_at(db: AsyncSession, rule_ids: list[uuid.UUID]) -> dict[uuid.UUID, datetime]:
    """Per rule: when its last roll-out was taken back, as long as nothing was rolled out after that. Only rules whose newest roll-out/roll-back entry is a roll-back appear."""
    if not rule_ids:
        return {}
    since = datetime.now(timezone.utc) - WINDOW
    rows = (await db.execute(
        select(AuditEvent.entity_id, AuditEvent.action, AuditEvent.status, AuditEvent.created_at)
        .where(AuditEvent.kind == "npt", AuditEvent.entity_id.in_([str(i) for i in rule_ids]), AuditEvent.action.in_(("deploy", "rollback")),
               AuditEvent.status.in_(("pending", "success", "error", "reverted", "removed", "revert_failed")), AuditEvent.created_at >= since)
        .order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc()))).all()
    newest: dict[str, tuple] = {}
    for entity_id, action, status, created_at in rows:
        if status not in _SHOWN[action]:
            continue
        newest.setdefault(entity_id, (action, status, created_at))
    return {uuid.UUID(e): at for e, (action, status, at) in newest.items() if action == "rollback" and status in _BACK}
