"""Four-eyes approval of firewall changes (R18, 1.43).

``approval_settings`` is the switch (one fixed row), ``approval_hosts`` the firewalls that need an approval while the mode is "selected".
``approval_requests`` holds one request to roll something out (the stored API call, what it would change, who asked, who decided) and
``approval_items`` one row per object in it, which is what "one open request per object and action" is enforced on.
Nothing here is read while the mode is "off": the gate (services/approval_gate.py) looks at the settings row and returns.
"""
import uuid
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Index, Integer, String, Text, text
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base

MODES = ("off", "all", "selected")
APPLIES_TO = ("everyone", "non_approvers")
MIN_EXPIRY_HOURS, MAX_EXPIRY_HOURS, DEFAULT_EXPIRY_HOURS = 1, 720, 72

# open: waiting for a decision. approved: decided and being executed right now (a few seconds, see DESIGN-APPROVAL 4.4).
# executed / failed: the stored call ran. rejected, withdrawn, expired, stale: closed without running.
STATUSES = ("open", "approved", "executed", "failed", "rejected", "withdrawn", "expired", "stale")
END_STATUSES = ("executed", "failed", "rejected", "withdrawn", "expired", "stale")
CLOSE_REASONS = ("by_requester", "requester_changed", "account_reset", "token_revoked", "approvals_disabled", "outcome_unknown")


def _now() -> datetime:
    return datetime.now(timezone.utc)


class ApprovalSettings(Base):
    """Single row, id fixed at 1 (singleton.get_or_create)."""
    __tablename__ = "approval_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    mode: Mapped[str] = mapped_column(String(16), nullable=False, default="off", server_default="off")
    applies_to: Mapped[str] = mapped_column(String(16), nullable=False, default="everyone", server_default="everyone")
    allow_self_approval: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    expiry_hours: Mapped[int] = mapped_column(Integer, nullable=False, default=DEFAULT_EXPIRY_HOURS, server_default=str(DEFAULT_EXPIRY_HOURS))
    # Q-1 (1.47): the kinds of change (approval_registry.APPROVAL_AREAS) that are NOT under the duty. Empty = all of them (the strict default, and what
    # every install had before the column existed); a key this release does not know is ignored on reading, which is the strict direction too.
    exempt_areas: Mapped[list] = mapped_column(JSON, nullable=False, default=list, server_default=text("'[]'::json"))
    updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_by: Mapped[str] = mapped_column(String(150), nullable=False, default="", server_default="")


class ApprovalHost(Base):
    """A firewall that needs an approval while ``approval_settings.mode`` is "selected" (its cluster partners need one too)."""
    __tablename__ = "approval_hosts"

    host_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="CASCADE"), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_now)
    created_by: Mapped[str] = mapped_column(String(150), nullable=False, default="", server_default="")


class ApprovalRequest(Base):
    __tablename__ = "approval_requests"
    __table_args__ = (Index("ix_approval_requests_status", "status"),)

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="open")
    route_key: Mapped[str] = mapped_column(String(80), nullable=False)             # key in services/approval_registry.py, e.g. "rules.deploy"
    call_method: Mapped[str] = mapped_column(String(8), nullable=False)
    call_path: Mapped[str] = mapped_column(String(255), nullable=False)
    call_query: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)   # only the fields the register allows; acknowledgements removed
    call_body: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)         # secrets are NOT stored here (approval_secret_store)
    host_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)     # the firewalls affected when it was asked
    summary: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)      # {code, params}: the line in the list, no prose
    preview: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)      # the preview at the time of the request, redacted
    comment: Mapped[str] = mapped_column(Text, nullable=False, default="")
    requested_by_id: Mapped[Optional[uuid.UUID]] = mapped_column(PGUUID(as_uuid=True), ForeignKey("admin_users.id", ondelete="SET NULL"), nullable=True)
    requested_by_name: Mapped[str] = mapped_column(String(150), nullable=False, default="")
    requested_via_token_id: Mapped[Optional[uuid.UUID]] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_now, onupdate=_now)
    decided_by_id: Mapped[Optional[uuid.UUID]] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    decided_by_name: Mapped[Optional[str]] = mapped_column(String(150), nullable=True)
    decided_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    decision_comment: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    self_approved: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    close_reason: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    # sha256 of the one-time key of the execution; only set while the request is "approved", never the key itself.
    nonce_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    result: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)       # {status_code, error:{code,params} | summary}
    correlation_id: Mapped[str] = mapped_column(String(36), nullable=False, default="")


class ApprovalItem(Base):
    """One object (and action) of a request; a bulk request has several. At most one ACTIVE item per object and action."""
    __tablename__ = "approval_items"
    __table_args__ = (
        Index("ix_approval_items_request", "request_id"),
        Index(
            "uq_approval_items_active", "object_kind", "object_id", "action", "host_id", unique=True,
            # object_id and host_id are often empty (a rule is deployed to all its targets, a network change has no object):
            # two empty values count as equal, or the one-open-request rule would not hold for them (PostgreSQL 15+, we ship 16).
            postgresql_where=text("active"), postgresql_nulls_not_distinct=True,
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    request_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("approval_requests.id", ondelete="CASCADE"), nullable=False)
    position: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    object_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    object_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)    # none for a network change (no object of OPNexus)
    action: Mapped[str] = mapped_column(String(16), nullable=False)
    host_id: Mapped[Optional[uuid.UUID]] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="true")
