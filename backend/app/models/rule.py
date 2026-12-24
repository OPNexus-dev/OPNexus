import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, String, false
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.config_key import config_key_column, register_config_key
from app.models.category import rule_categories
from app.models.rule_target import rule_targets
from app.models.policy import rule_groups


class FirewallRule(Base):
    """A centrally-authored rule. Pushing it to a host happens via
    services/rule_deploy_service.py, which records one RuleDeployment row
    per (rule, host)."""

    __tablename__ = "firewall_rules"

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    config_key: Mapped[str] = config_key_column()
    description: Mapped[str] = mapped_column(String(255))
    interface: Mapped[str] = mapped_column(String(64))
    direction: Mapped[str] = mapped_column(String(8))
    ipprotocol: Mapped[str] = mapped_column(String(8), default="inet")
    protocol: Mapped[str] = mapped_column(String(16), default="any")
    action: Mapped[str] = mapped_column(String(16), default="pass")
    source_net: Mapped[str] = mapped_column(String(128), default="any")
    source_port: Mapped[str | None] = mapped_column(String(32), nullable=True)
    destination_net: Mapped[str] = mapped_column(String(128), default="any")
    destination_port: Mapped[str | None] = mapped_column(String(32), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    log: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    # Where a NEW rule lands in the firewall's rule list: "end" (OPNsense default: behind all existing rules of its
    # priority group) or "top" (in front of them, moveRuleBefore). A block rule behind a pass-any rule never matches.
    placement: Mapped[str] = mapped_column(String(8), default="end", server_default="end")
    # Categories (1.47, B-1b). While ``categories_managed`` is false OPNexus never sends the field to a firewall: categories set by hand there stay
    # as they are and the payload of the rule is what it was before categories existed. True (also with no category: "none") = OPNexus owns the field.
    categories_managed: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    targets: Mapped[list["OpnsenseHost"]] = relationship("OpnsenseHost", secondary=rule_targets)
    groups: Mapped[list["DeviceGroup"]] = relationship("DeviceGroup", secondary=rule_groups)
    categories: Mapped[list["FirewallCategory"]] = relationship("FirewallCategory", secondary=rule_categories, lazy="selectin", order_by="FirewallCategory.name")
    deployments: Mapped[list["RuleDeployment"]] = relationship(
        "RuleDeployment", back_populates="rule", cascade="all, delete-orphan"
    )
    # Owner, ticket, review date, expiry (R22): its own table, read only through selectinload / explicit queries and
    # removed by the database with the rule (never part of the rule's wire payload, snapshot or revisions).
    lifecycle: Mapped["RuleLifecycle | None"] = relationship(
        "RuleLifecycle", uselist=False, back_populates="rule", cascade="all, delete-orphan", passive_deletes=True, lazy="raise_on_sql"
    )


register_config_key(FirewallRule, "r")
