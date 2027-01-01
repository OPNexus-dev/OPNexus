"""The block list (1.48, N2): addresses that are blocked on every target of one alias, each with a reason and, mostly, an expiry.

The entries are the truth; the content of the alias ``OPNexus_Blocklist`` is written from them (services/blocklist_service.py) and goes to
the firewalls through the normal alias deploy. The one settings row names that alias and the two block rules that use it.
"""
import uuid
from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Integer, String
from sqlalchemy.dialects.postgresql import JSONB, UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def _now() -> datetime:
    return datetime.now(timezone.utc)


class BlocklistSettings(Base):
    __tablename__ = "blocklist_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)          # always 1
    # RESTRICT: the alias cannot go while the block list is set up (release it first, then the alias is a normal one again).
    alias_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("firewall_aliases.id", ondelete="RESTRICT"))
    rule4_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), ForeignKey("firewall_rules.id", ondelete="SET NULL"), nullable=True)
    rule6_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), ForeignKey("firewall_rules.id", ondelete="SET NULL"), nullable=True)
    # Addresses whose time is over and that a firewall may still hold: what the expiry job is allowed to take off the firewalls.
    expired: Mapped[list] = mapped_column(JSONB, default=list, server_default="[]")
    # Per firewall on which the expiry job could not lift: {host id: {"count", "since", "retry_after", "reason"}}.
    failures: Mapped[dict] = mapped_column(JSONB, default=dict, server_default="{}")


class BlocklistEntry(Base):
    __tablename__ = "blocklist_entries"

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    address: Mapped[str] = mapped_column(String(64), unique=True)       # normalized: single address without prefix, else network/prefix
    reason: Mapped[str] = mapped_column(String(255))
    created_by: Mapped[str] = mapped_column(String(128), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)   # None = until removed
