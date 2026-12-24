import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def _now() -> datetime:
    return datetime.now(timezone.utc)


class FirmwareRunLog(Base):
    """The log of one firmware update or major upgrade that OPNexus started on a firewall (1.47, B-8).

    The firewall keeps only the log of the LAST firmware action in one file (`core/firmware/upgradestatus`): the next check, plugin job or
    update overwrites it, and a restart may clear it. So OPNexus copies it while the job runs (services/firmware_log_service.py) and keeps the
    copy here: redacted (no secrets, no mirror keys), cut to a fixed size, the last ``KEEP_PER_HOST`` runs per firewall."""

    __tablename__ = "firmware_run_logs"

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    host_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="CASCADE"), index=True)
    host_name: Mapped[str] = mapped_column(String(120))
    operation_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    action: Mapped[str] = mapped_column(String(20))                       # update | major_update
    actor: Mapped[str] = mapped_column(String(150))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    # running | done | reboot | error (what the firewall reported) | no_log | lost | timeout (OPNexus could not see the end)
    outcome: Mapped[str] = mapped_column(String(20), default="running")
    version_before: Mapped[str | None] = mapped_column(String(64), nullable=True)
    log_text: Mapped[str] = mapped_column(Text, default="")
    log_chars: Mapped[int] = mapped_column(Integer, default=0)            # length of the log as the firewall sent it
    truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    redactions: Mapped[int] = mapped_column(Integer, default=0)
    seen_busy: Mapped[bool] = mapped_column(Boolean, default=False)
    raw_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    unreachable_since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
