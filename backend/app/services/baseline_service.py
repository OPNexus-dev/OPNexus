"""The configuration baseline of a firewall (1.47, A-3): set it, read it, end it, list its history, and protect its backup file.

A baseline marks ONE stored backup of ONE firewall as "the state it is supposed to be in" (table ``config_baselines``, model
``config_baseline``). It is what the nightly comparison (A-4) and the page (A-5) will measure against. This module only keeps the record:

* ``set_baseline`` checks that the backup belongs to the firewall, can be read and is a valid OPNsense configuration (parsed with defusedxml, the
  same parser as the comparison), ends the previous baseline of that firewall, and writes the audit entry. The audit entry carries who, which
  backup and its hash, never the content.
* **A backup that a live baseline points to is never deleted** (the retention in ``backup_schedule_service._prune`` asks ``protected_ids`` first;
  a future manual delete must call ``ensure_deletable``). Without the file the baseline would silently turn into "nothing to compare with".
* Nothing here talks to a firewall. A baseline is state, not an object: it is not part of the configuration export.

Errors are ``BaselineError`` with a short ``reason`` (``snapshot_missing``, ``snapshot_invalid``, ``snapshot_protected``) for the router to map.
"""
from __future__ import annotations

import hashlib
import os
import uuid
from datetime import datetime, timezone

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.config_baseline import ConfigBaseline
from app.models.host import OpnsenseHost
from app.services import audit_service, backup_store
from app.services.backup_diff_service import InvalidConfig, parse_redacted
from app.services.notification_mute_service import clean_note

NOTE_LIMIT = 300
HISTORY_LIMIT = 200
_SNAPSHOT_NAME_LIMIT = 100


class BaselineError(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _read_valid(host_id: uuid.UUID, snapshot_id: str) -> bytes:
    """The content of the stored backup, or a BaselineError: not there (also for a name that points elsewhere, or a backup of another firewall) or no configuration."""
    if not snapshot_id or len(snapshot_id) > _SNAPSHOT_NAME_LIMIT or not snapshot_id.endswith(".xml"):
        raise BaselineError("snapshot_missing")
    content = backup_store.read_snapshot(host_id, snapshot_id)
    if content is None:
        raise BaselineError("snapshot_missing")
    try:
        parse_redacted(content, os.urandom(16))
    except InvalidConfig:
        raise BaselineError("snapshot_invalid") from None
    return content


async def get_active(db: AsyncSession, host_id: uuid.UUID) -> ConfigBaseline | None:
    return await db.scalar(select(ConfigBaseline).where(ConfigBaseline.host_id == host_id, ConfigBaseline.active.is_(True)))


async def list_history(db: AsyncSession, host_id: uuid.UUID, limit: int = HISTORY_LIMIT) -> list[ConfigBaseline]:
    """All baselines of the firewall, newest first (the active one first), at most ``limit``."""
    rows = await db.scalars(select(ConfigBaseline).where(ConfigBaseline.host_id == host_id)
                            .order_by(ConfigBaseline.approved_at.desc(), ConfigBaseline.id).limit(max(1, min(limit, HISTORY_LIMIT))))
    return list(rows.all())


async def set_baseline(db: AsyncSession, host: OpnsenseHost, snapshot_id: str, by: str, note: str | None = None) -> ConfigBaseline:
    """Makes the stored backup ``snapshot_id`` of ``host`` its baseline. The previous baseline of this firewall ends in the same transaction.
    Commits; writes the audit entry after the commit (like the neighbouring services)."""
    content = _read_valid(host.id, snapshot_id)
    now = _now()
    await db.execute(update(ConfigBaseline).where(ConfigBaseline.host_id == host.id, ConfigBaseline.active.is_(True))
                     .values(active=False, deactivated_at=now, deactivated_by=by[:150]))
    row = ConfigBaseline(host_id=host.id, snapshot_id=snapshot_id, sha256=hashlib.sha256(content).hexdigest(), approved_by=by[:150],
                         approved_at=now, note=clean_note(note, NOTE_LIMIT), active=True)
    db.add(row)
    # The file could have been removed since it was read (a retention run that began before this baseline existed): look once more before the commit.
    if backup_store.read_snapshot(host.id, snapshot_id) is None:
        await db.rollback()
        raise BaselineError("snapshot_missing")
    await db.commit()
    await audit_service.persist(
        kind="backup", action="baseline_set", status="accepted", entity_id=str(row.id), entity_name=host.name, host_id=str(host.id), host_name=host.name,
        message=snapshot_id, details={"snapshot_id": snapshot_id, "sha256": row.sha256, "approved_by": row.approved_by, "note": row.note})
    return row


async def deactivate(db: AsyncSession, host: OpnsenseHost, by: str) -> ConfigBaseline | None:
    """Ends the active baseline of the firewall (its backup becomes subject to the normal retention again). None = there was none."""
    row = await get_active(db, host.id)
    if row is None:
        return None
    row.active = False
    row.deactivated_at = _now()
    row.deactivated_by = by[:150]
    await db.commit()
    await audit_service.persist(
        kind="backup", action="baseline_off", status="accepted", entity_id=str(row.id), entity_name=host.name, host_id=str(host.id), host_name=host.name,
        message=row.snapshot_id, details={"snapshot_id": row.snapshot_id, "sha256": row.sha256})
    return row


async def protected_ids(db: AsyncSession, host_id: uuid.UUID) -> set[str]:
    """The backups of this firewall that must not be deleted: the one of its active baseline."""
    return set((await db.scalars(select(ConfigBaseline.snapshot_id).where(ConfigBaseline.host_id == host_id, ConfigBaseline.active.is_(True)))).all())


async def is_protected(db: AsyncSession, host_id: uuid.UUID, snapshot_id: str) -> bool:
    return snapshot_id in await protected_ids(db, host_id)


async def ensure_deletable(db: AsyncSession, host_id: uuid.UUID, snapshot_id: str) -> None:
    """For every code path that deletes one stored backup on request (there is none today): refuses with ``snapshot_protected`` while the backup is the
    active baseline; the baseline has to be ended first."""
    if await is_protected(db, host_id, snapshot_id):
        raise BaselineError("snapshot_protected")
