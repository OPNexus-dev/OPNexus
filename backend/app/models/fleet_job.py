import uuid
from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Index, Integer, JSON, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def _now() -> datetime:
    return datetime.now(timezone.utc)


class FleetJob(Base):
    """One job for a fixed set of firewalls that OPNexus carries out step by step, in waves (1.47, B-4; shared with the settings roll-out A-13).

    The job is a one-time act, not a central object with a desired state: ``subject`` says what (B-4: ``{"plugin": "os-..."}``), ``kind`` how
    (plugin_install, plugin_remove, plugin_lock, plugin_unlock). The leader loop (services/fleet_job_runner.py) takes one step per round; the state
    lives in these rows so a failover continues where the old leader stopped, and nothing is ever repeated on its own (a step whose outcome is unknown
    stops the job)."""

    __tablename__ = "fleet_jobs"

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    kind: Mapped[str] = mapped_column(String(24))
    subject: Mapped[dict] = mapped_column(JSON, default=dict)
    # draft | running | awaiting_confirm | paused | done | failed | cancelled
    status: Mapped[str] = mapped_column(String(20), default="draft", index=True)
    options: Mapped[dict] = mapped_column(JSON, default=dict)                    # canary_host_id, wave_size, confirm_minutes, pause_after_wave
    acknowledged_risks: Mapped[list] = mapped_column(JSON, default=list)         # frozen at the start
    fingerprint: Mapped[str] = mapped_column(String(64), default="")             # of the content when the draft was made
    current_wave: Mapped[int] = mapped_column(Integer, default=0)
    revision: Mapped[int] = mapped_column(Integer, default=0)                    # optimistic (like RolloutRun.revision)
    pause_reason: Mapped[str | None] = mapped_column(String(40), nullable=True)
    pause_detail: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_by: Mapped[str] = mapped_column(String(150))
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    started_by: Mapped[str | None] = mapped_column(String(150), nullable=True)
    started_by_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    step_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)   # the last step of the runner
    end_reason: Mapped[str | None] = mapped_column(String(24), nullable=True)    # why a job that is over ended: cancelled | reverted | expired (None: done, failed or still open)


class FleetJobItem(Base):
    """One firewall of a fleet job: what is to be done there, in which wave and order, and how far it is."""

    __tablename__ = "fleet_job_items"
    __table_args__ = (UniqueConstraint("job_id", "host_id", name="uq_fleet_job_host"), Index("ix_fleet_job_items_status", "status"))

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    job_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("fleet_jobs.id", ondelete="CASCADE"), index=True)
    host_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="SET NULL"), nullable=True)
    host_name: Mapped[str] = mapped_column(String(120))
    wave: Mapped[int] = mapped_column(Integer, default=0)
    position: Mapped[int] = mapped_column(Integer, default=0)
    action: Mapped[str] = mapped_column(String(16))                               # install | remove | lock | unlock (B-4); add | set | del | none (A-13)
    target_uuid: Mapped[str | None] = mapped_column(String(64), nullable=True)
    expected_before: Mapped[dict] = mapped_column(JSON, default=dict)             # the state read when the draft was made (no secrets)
    # queued | waiting | running | verifying | done | unchanged | failed | not_started | unclear | blocked | skipped | pending_confirm | confirmed | reverted | revert_failed
    status: Mapped[str] = mapped_column(String(20), default="queued")
    phase: Mapped[str | None] = mapped_column(String(20), nullable=True)
    phase_since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    host_operation_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    result: Mapped[dict] = mapped_column(JSON, default=dict)                      # {code, params, log_excerpt}
    before: Mapped[dict] = mapped_column(JSON, default=dict)
    after: Mapped[dict] = mapped_column(JSON, default=dict)
    revert_deadline: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
