"""Lifecycle data of a centrally managed filter rule: owner, ticket, review date, expiry (R22).

Deliberately its own table (1:1 to ``firewall_rules``, removed with the rule) and not columns of the rule: nothing in here
may reach the firewall, the preview hash, the revisions or the configuration as code, and a table that the rule never
reads cannot leak into them by accident (docs/DESIGN-CAPACITY-LIFECYCLE.md B3).

``updated_at``/``updated_by`` are the version mark of THIS row (R23): they change when a person edits the lifecycle data
(owner, ticket, review date, expiry, recertification) and never when the expiry job moves ``expiry_state``; the rule's own
``updated_at`` is not touched either, so an editor of the draft gets no conflict from a lifecycle edit.
"""
import uuid
from datetime import date, datetime, timezone

from sqlalchemy import JSON, Boolean, Date, DateTime, ForeignKey, Integer, String, false
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base

# States of the expiry (docs/DESIGN-CAPACITY-LIFECYCLE.md B3/B4). ``none``: no automatic expiry is set.
EXPIRY_STATES = ("none", "scheduled", "running", "verifying", "done", "skipped", "failed", "missed")
# What the report calls a problem: the automatic switch-off did not (or could not) happen.
PROBLEM_STATES = ("skipped", "failed", "missed")
# Reasons for a skipped expiry that are normal for a while (a maintenance runs, a firewall reboots): the alarm waits an hour for them.
TRANSIENT_REASONS = ("open_deployment", "maintenance", "cleanup", "unreachable")
# The job is working on the rule: the expiry must not be changed underneath it.
ACTIVE_STATES = ("running", "verifying")


def _now() -> datetime:
    return datetime.now(timezone.utc)


class RuleLifecycle(Base):
    __tablename__ = "rule_lifecycle"

    rule_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("firewall_rules.id", ondelete="CASCADE"), primary_key=True)
    owner: Mapped[str | None] = mapped_column(String(150), nullable=True)
    ticket: Mapped[str | None] = mapped_column(String(100), nullable=True)
    review_on: Mapped[date | None] = mapped_column(Date, nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reviewed_by: Mapped[str | None] = mapped_column(String(150), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # True: switch the rule off when it expires (through the normal deploy path). False: reminder and report only.
    auto_disable: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())
    expiry_state: Mapped[str] = mapped_column(String(16), nullable=False, default="none", server_default="none")
    # State machine of the expiry job (R22-3): when it first became due, how often it was tried, when to try next.
    expiry_since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expiry_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    expiry_next_try: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Last reason: {"code": ..., plus parameters}; findings without addresses.
    expiry_detail: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_now)
    updated_by: Mapped[str] = mapped_column(String(150), nullable=False, default="")

    rule: Mapped["FirewallRule"] = relationship("FirewallRule", back_populates="lifecycle")
