"""A scheduled report that is sent by e-mail (1.47, A-8, migration 0062).

One row per schedule: which report (``kind``), how often (``cadence`` with weekday / day of month and the hour in UTC), to whom (``recipients``), in which language,
optionally narrowed to the firewalls of one device group (``group_id``; no foreign key on purpose: a group that vanished must not silently widen the report to every
firewall, the send is skipped instead), and the account that planned it (``planned_by``, the account whose rights are checked AGAIN at every send).

The state that keeps a restart from sending twice lives here and nowhere else: ``next_run_at`` is moved to the next slot in the same transaction that claims the due slot,
``last_status`` is ``sending`` while the mail is being built and sent. A row left in ``sending`` for good (the process died) is closed as ``failed`` by the next round.

``kind``         changes | security | recertification | baselines
``cadence``      daily | weekly | monthly (``weekday`` 0 = Monday for weekly, ``day_of_month`` 1..28 for monthly)
``last_status``  sending | sent | skipped | failed;  ``last_detail`` {"reason": code, "recipients": n, ...}: codes and counts only, never report content
"""
import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, Index, SmallInteger, String
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def _now() -> datetime:
    return datetime.now(timezone.utc)


class ReportSchedule(Base):
    __tablename__ = "report_schedules"
    __table_args__ = (Index("ix_report_schedules_enabled_next", "enabled", "next_run_at"),)

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    kind: Mapped[str] = mapped_column(String(24), nullable=False)
    cadence: Mapped[str] = mapped_column(String(8), nullable=False)
    weekday: Mapped[int | None] = mapped_column(SmallInteger, nullable=True)
    day_of_month: Mapped[int | None] = mapped_column(SmallInteger, nullable=True)
    hour_utc: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=6, server_default="6")
    recipients: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    language: Mapped[str] = mapped_column(String(2), nullable=False, default="en", server_default="en")
    group_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="true")
    planned_by: Mapped[str] = mapped_column(String(150), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_now)
    next_run_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_status: Mapped[str | None] = mapped_column(String(12), nullable=True)
    last_detail: Mapped[dict | None] = mapped_column(JSON, nullable=True)
