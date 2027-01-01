"""Guarded Change alpha (lab): guarded single filter-rule changes with injected client tests on the firewall.

GuardedChangeProfile    what to test from which perspective: source interface (device), reserved test IP, probes with
                     their success criteria, window length. One profile belongs to one firewall (interface names differ).
GuardedChangeOperation  one guarded change on one firewall. Its id is the op_id the firewall journal uses. ``holds_lock`` is
                     the server-side write lock of the firewall: while it is true every OPNexus write to that firewall is
                     refused (services/guarded_change/gate.py). A partial unique index allows one holder per firewall.
GuardedChangeRollout    an ordered list of operations on several firewalls; the first one that does not end "confirmed"
                     stops the rest.
"""
import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint, false, text
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def _now() -> datetime:
    return datetime.now(timezone.utc)


class GuardedChangeProfile(Base):
    __tablename__ = "guarded_change_profiles"
    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    host_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="CASCADE"),
                                               nullable=False, index=True)
    source_iface: Mapped[str] = mapped_column(String(32), nullable=False)
    test_ip: Mapped[str] = mapped_column(String(45), nullable=False)
    probes: Mapped[list] = mapped_column(JSON, nullable=False)
    window_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=300)
    # the profile "Deploy guarded" on the rules page uses for this firewall (at most one per firewall)
    is_default: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())
    created_by: Mapped[str] = mapped_column(String(150), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class GuardedChangeRollout(Base):
    __tablename__ = "guarded_change_rollouts"
    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    # [{"host_id", "profile_id", "change"}] in order
    steps: Mapped[list] = mapped_column(JSON, nullable=False)
    current: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="running")  # running|completed|stopped|split
    # B5.5: sequential (one after the other) | linked (one window on all firewalls, confirmed or rolled back together)
    mode: Mapped[str] = mapped_column(String(16), nullable=False, default="sequential", server_default="sequential")
    stop_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str] = mapped_column(String(150), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class GuardedChangeOperation(Base):
    __tablename__ = "guarded_change_operations"
    __table_args__ = (
        Index("uq_guarded_change_lock_per_host", "host_id", unique=True, postgresql_where=text("holds_lock")),
        Index("ix_guarded_change_operations_state", "state"),
    )
    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    request_key: Mapped[str | None] = mapped_column(String(80), nullable=True, unique=True)
    # SET NULL (0043, review F3): deleting a firewall keeps the operations, their events and evidence (audit trail);
    # hosts.delete refuses while an operation of the host is open or holds the write lock
    host_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="SET NULL"),
                                                      nullable=True, index=True)
    host_name: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    profile_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    profile: Mapped[dict] = mapped_column(JSON, nullable=False)          # frozen copy at start
    change: Mapped[dict] = mapped_column(JSON, nullable=False)           # {"op": "add"|"set", "uuid"?, "rule": {...}}
    rollout_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), nullable=True, index=True)
    rollout_step: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # process phase (see services/guarded_change/engine.py) and the classified end result
    state: Mapped[str] = mapped_column(String(24), nullable=False, default="queued")
    outcome: Mapped[str | None] = mapped_column(String(16), nullable=True)   # confirmed|rolled_back|conflict|failed|inconclusive|refused
    change_state: Mapped[str] = mapped_column(String(24), nullable=False, default="not_applied")
    intended_outcome: Mapped[str | None] = mapped_column(String(16), nullable=True)   # why a rollback was requested
    resume_state: Mapped[str | None] = mapped_column(String(24), nullable=True)       # where reconciling came from
    holds_lock: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    fw_state: Mapped[str | None] = mapped_column(String(24), nullable=True)
    fw_status: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    capability: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    preflight: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    pretest: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    posttest: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    probe_job: Mapped[str | None] = mapped_column(String(16), nullable=True)
    retests: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    deadline_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    window_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=300)
    events: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    lease_owner: Mapped[str | None] = mapped_column(String(64), nullable=True)
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    unreachable_since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str] = mapped_column(String(150), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Fristüberschreitung: deadline passed and the firewall has not proven the rollback (own alarmed state "overdue")
    overdue_since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Three different things after a conflict / failure (see services/guarded_change/service.py):
    #   acknowledged_*  Kenntnisnahme: a person has seen it. Changes nothing, releases nothing.
    #   resolution      "verified": a person resolved it by hand AND the firewall proved that no unconfirmed value is
    #                   left and pf reflects the configuration -> lock released.
    #                   "released_unverified": lock released by a person WITHOUT proof (firewall unreachable) -
    #                   never shown as done/safe.
    resolution: Mapped[str | None] = mapped_column(String(24), nullable=True)
    resolved_by: Mapped[str | None] = mapped_column(String(150), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolution_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    resolution_detail: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    acknowledged_by: Mapped[str | None] = mapped_column(String(150), nullable=True)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ack_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    # optimistic concurrency (0043, review F1/F11): every UPDATE checks and increments it. A user action and an engine
    # step that both started from the same row can no longer overwrite each other; the later commit fails and retries.
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")

    __mapper_args__ = {"version_id_col": version}

    @property
    def level(self) -> str:
        """"basic" (no test profile: kept by a person, else the firewall rolls back) or "full" (with tests). Stored inside
        the frozen profile copy - no column of its own."""
        return (self.profile or {}).get("level") or "full"


class GuardedChangeAlert(Base):
    """r6: a Guarded Change alarm reported by a firewall (its sequenced ALERTS stream), kept separately from the operation's
    technical result - an alarm that arrives after an operation ended never rewrites that result.

    phase    during_operation  raised before the operation's journal was final (part of its own history)
             late              raised after the operation's final firewall state (firewall clock on both sides)
             unknown_operation the operation is not one of this OPNexus (e.g. started elsewhere)
             no_operation      not about one operation (journal unreadable, alarm stream gap/reset, ...)
    blocks   a late/unknown/no-operation alarm whose type means the protection state is NOT proven: the firewall's
             OPNexus write lock is held until the firewall verifies the state again (verify endpoint)."""
    __tablename__ = "guarded_change_alerts"
    __table_args__ = (Index("ix_guarded_change_alerts_host_open", "host_id", "blocks", "cleared_at"),
                      # r7 (review R6R-01): unique per firewall - a deleted and re-added firewall re-reads its alarms
                      UniqueConstraint("host_id", "fw_alert_id", name="uq_guarded_change_alerts_host_fw_alert"))
    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    host_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="SET NULL"),
                                                      nullable=True, index=True)
    host_name: Mapped[str] = mapped_column(String(120), nullable=False, default="", server_default="")
    fw_alert_id: Mapped[str] = mapped_column(String(100), nullable=False)   # "<stream>:<seq>" (or synthetic)
    stream: Mapped[str | None] = mapped_column(String(32), nullable=True)
    seq: Mapped[int | None] = mapped_column(Integer, nullable=True)
    op_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), nullable=True, index=True)
    alert: Mapped[str] = mapped_column(String(80), nullable=False)
    detail: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    fw_time: Mapped[float | None] = mapped_column(Float, nullable=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    phase: Mapped[str] = mapped_column(String(20), nullable=False)
    op_state_at_receipt: Mapped[str | None] = mapped_column(String(24), nullable=True)
    op_outcome_at_receipt: Mapped[str | None] = mapped_column(String(16), nullable=True)
    blocks: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=text("false"))
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    cleared_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cleared_by: Mapped[str | None] = mapped_column(String(150), nullable=True)
    clear_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    clear_detail: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    acknowledged_by: Mapped[str | None] = mapped_column(String(150), nullable=True)
    ack_note: Mapped[str | None] = mapped_column(Text, nullable=True)


class GuardedChangeAlertCursor(Base):
    """Per firewall: the alarm stream and the highest sequence number stored (advanced in the same transaction as the
    inserts, so a crash or restart neither loses nor duplicates an alarm)."""
    __tablename__ = "guarded_change_alert_cursors"
    host_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="CASCADE"),
                                               primary_key=True)
    stream: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    last_ok_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)


class GuardedChangeGuiWrite(Base):
    """r6: a write through the GUI gateway that the write check allowed and that is still on its way to the firewall.
    Starting a Guarded Change operation waits until none is left for the firewall (or refuses), so a GUI write can never
    overlap the start of a guarded change - across backend workers, because it is a row, not process memory."""
    __tablename__ = "guarded_change_gui_writes"
    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    host_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="CASCADE"),
                                               nullable=False, index=True)
    gui_session_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    method: Mapped[str] = mapped_column(String(10), nullable=False)
    path: Mapped[str] = mapped_column(String(300), nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
