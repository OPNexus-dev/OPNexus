"""The configuration baseline of a firewall (1.47, A-3, migration 0048): "this stored backup is how the firewall is supposed to look".

One row per firewall (also per node of an HA pair: nothing here knows about pairs) and approved backup. At most ONE row per firewall is
active; the index below enforces it, not the code. An ended row stays as history (who approved what, when, and who ended it). The row points at
a stored backup file by its name (``backup_store``: ``<backup_dir>/<host_id>/<snapshot_id>``) and keeps the SHA-256 of the file content, so a
file that was changed or swapped later is noticed. The content itself is never stored here. The rows go with their firewall.

A baseline is state, not an object: it is not part of the configuration export (configuration as code).
"""
import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, String, text
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def _now() -> datetime:
    return datetime.now(timezone.utc)


class ConfigBaseline(Base):
    __tablename__ = "config_baselines"
    __table_args__ = (
        Index("ix_config_baselines_host_id", "host_id"),
        Index("uq_config_baselines_active", "host_id", unique=True, postgresql_where=text("active")),
    )

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    host_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="CASCADE"), nullable=False)
    snapshot_id: Mapped[str] = mapped_column(String(100), nullable=False)       # file name of the stored backup (a UTC time stamp plus ".xml")
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)             # of the file content when it was approved
    approved_by: Mapped[str] = mapped_column(String(150), nullable=False)
    approved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_now)
    note: Mapped[str | None] = mapped_column(String(300), nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    deactivated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deactivated_by: Mapped[str | None] = mapped_column(String(150), nullable=True)
