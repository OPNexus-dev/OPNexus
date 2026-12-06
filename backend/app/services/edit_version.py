"""Optimistic edit check for objects that have no ``updated_at`` of their own (R23).

Two people open the same object, both change something, the second save would silently overwrite the first. The server
sends a ``version`` with the object (a short fingerprint of what is editable), the editor sends it back as
``expected_version``, and a save whose version no longer fits is refused with "changed in the meantime, reload". The
check is optional on purpose: a script that does not send a version keeps working as before.
"""
import hashlib
import json
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.audit import AuditEvent

# Audit entries that stand for a finished write: the request log ("accepted") and the entries services write themselves ("success").
_WRITTEN = ("accepted", "success")


def version_of(**editable) -> str:
    """A stable fingerprint of the editable values (order of keys and of sets does not matter)."""
    canonical = json.dumps(editable, sort_keys=True, default=lambda o: sorted(o) if isinstance(o, (set, frozenset)) else str(o), separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()[:16]


def _stamp(value) -> str:
    return value.isoformat() if isinstance(value, datetime) else str(value)


def conflict(known: tuple[str, str] | None = None, *, named: bool = True):
    """The 409 for "changed in the meantime". With a known last editor ``(by, at)`` the answer carries who and when: as the
    code ``EDIT_CONFLICT_BY`` for ``named`` objects, and as extra ``params`` of the old generic code where that code must stay
    (the checks of 1.42). Without one it is the generic code, exactly as before."""
    if known is None:
        return api_error(409, ErrorCode.EINTRAG_WURDE_INZWISCHEN_GEAENDERT_NEU_LADEN_UND_AENDERUNGEN_B5A5CE87)
    by, at = known
    return api_error(409, ErrorCode.EDIT_CONFLICT_BY if named else ErrorCode.EINTRAG_WURDE_INZWISCHEN_GEAENDERT_NEU_LADEN_UND_AENDERUNGEN_B5A5CE87, by=by, at=at)


def secret_mark(name: str) -> str:
    """Stands for a stored secret in a version: a hash of it (empty when none is stored), never the secret itself. A new value
    changes the version; reading the version tells nothing about the value."""
    from app.services import notification_secret_store
    value = notification_secret_store.read_secret(name)
    return hashlib.sha256(value.encode()).hexdigest() if value else ""


def ensure_current(expected: str | None, current: str) -> None:
    if expected is not None and expected != current:
        raise conflict()


def ensure_current_time(expected, current) -> None:
    """The same for objects that do have ``updated_at``."""
    if expected is not None and expected != current:
        raise conflict()


async def last_change(db: AsyncSession, kind: str, entity_id: str | None, actions: tuple[str, ...] = ("edit",)) -> tuple[str, str] | None:
    """Who changed this object last and when, from the audit trail: the newest finished write of one of ``actions`` for the
    kind and object (``entity_id`` None: the entries without an object, e.g. singleton settings). None when nothing is recorded."""
    query = select(AuditEvent.actor, AuditEvent.created_at).where(
        AuditEvent.kind == kind, AuditEvent.action.in_(actions), AuditEvent.status.in_(_WRITTEN),
        AuditEvent.entity_id.is_(None) if entity_id is None else AuditEvent.entity_id == str(entity_id),
    ).order_by(AuditEvent.created_at.desc()).limit(1)
    row = (await db.execute(query)).first()
    return (row.actor, _stamp(row.created_at)) if row else None


async def check(db: AsyncSession, expected, current, kind: str | None = None, entity_id: str | None = None, *,
                actions: tuple[str, ...] = ("edit",), by: str | None = None, at=None, named: bool = True) -> None:
    """Refuses a save made over somebody else's change; ``expected`` None (the caller sends no version) never refuses.

    The last editor comes from ``by``/``at`` when the object stores them (roles, GUI access, Settings > Operation), otherwise
    from the audit entry for ``kind`` and ``entity_id``; with neither the answer has no name. ``named=False`` keeps the old
    generic code (1.42 checks) and only adds ``by``/``at`` to its params. Nothing is queried unless the check fails."""
    if expected is None or expected == current:
        return
    known = (by, _stamp(at)) if by and at else None
    if known is None and kind is not None:
        known = await last_change(db, kind, entity_id, actions)
    raise conflict(known, named=named)
