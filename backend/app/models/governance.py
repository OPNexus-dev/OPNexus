"""Separation of duties (singleton row): may operators roll changes out themselves?"""
from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, Integer
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class GovernanceSettings(Base):
    __tablename__ = "governance_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # False: an operator prepares changes (edit, preview) but only an admin may deploy them.
    operators_may_deploy: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    # True: a deploy of a rule needs a comment (kept in the audit entry of every deployment it causes). Default off.
    require_deploy_comment: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")

    # Rule cleanup (1.31). At most this many rules per cleanup operation (default 10, ceiling 25).
    cleanup_max_rules: Mapped[int] = mapped_column(Integer, nullable=False, default=10)
    # A rule must have been switched off (and confirmed) this many days before it may be deleted (minimum 1).
    cleanup_delete_min_days: Mapped[int] = mapped_column(Integer, nullable=False, default=7)
    # IPs/CIDRs the admin manages the firewalls from; no rule that could match them may be cleaned up. Empty list =
    # the cleanup is locked (fail closed). Only an admin may change it.
    cleanup_management_sources: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    # Extra TCP ports the firewalls are managed on (besides the API port of base_url, 443, 80 and 22): a rule that
    # could match a management source on one of them is protected too. Only an admin may change it.
    cleanup_management_ports: Mapped[list] = mapped_column(JSON, nullable=False, default=list)

    # Rule lifecycle (R22): owner, ticket, review date and expiry per central rule. Off by default; off = nothing of it is
    # visible in the API or the interface and the expiry job starts nothing.
    rule_lifecycle_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    # When it was last switched on: an expiry that passed BEFORE is not carried out afterwards (state "missed").
    rule_lifecycle_enabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rule_review_interval_days: Mapped[int] = mapped_column(Integer, nullable=False, default=365, server_default="365")
    rule_review_warn_days: Mapped[int] = mapped_column(Integer, nullable=False, default=14, server_default="14")
    rule_expiry_warn_days: Mapped[int] = mapped_column(Integer, nullable=False, default=7, server_default="7")
    # R20: new firewall from a blueprint. Default off: the menu entry and the host action stay away, the interface is as it was.
    blueprints_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    # Guarded Change (beta): whether the web interface shows it (menu, guarded deploy, host pages). Default off. Running operations,
    # locks and alarms work whatever it says (the switch only hides, it never stops a guard).
    guarded_change_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    # Guarded Change: the change types outside the normal beta (virtual IPs/CARP, linked rollouts, gateway, VLAN network, interface
    # address, WireGuard peer). Default off, enforced by the server when a change is STARTED; never stops a running guard.
    guarded_change_experimental_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
