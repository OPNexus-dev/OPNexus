"""Firewall categories (OPNsense ``firewall/category``) as a central object (1.47, B-1a).

The same shape as the alias (alias.py, alias_deployment.py, alias_target.py and the group/revision tables of policy.py), kept in one module because
it is new. The identity of a category is its NAME (like an alias): the UUID a firewall gives it differs from firewall to firewall, the name does not.
``created_by_opnexus`` on the deployment says whether OPNexus created the category on that firewall (then removing it deletes it) or took over one
that was there already (then removing only lets go of it)."""
import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, Column, DateTime, ForeignKey, Index, String, Table, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base

category_targets = Table(
    "category_targets",
    Base.metadata,
    Column("category_id", PGUUID(as_uuid=True), ForeignKey("firewall_categories.id", ondelete="CASCADE"), primary_key=True),
    Column("host_id", PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="CASCADE"), primary_key=True),
)

category_groups = Table(
    "category_groups",
    Base.metadata,
    Column("category_id", PGUUID(as_uuid=True), ForeignKey("firewall_categories.id", ondelete="CASCADE"), primary_key=True),
    Column("group_id", PGUUID(as_uuid=True), ForeignKey("device_groups.id", ondelete="CASCADE"), primary_key=True),
)


# Which categories a central rule / alias carries (1.47, B-1b). A category that is still assigned cannot be deleted (RESTRICT); the rows go with the rule or alias.
rule_categories = Table(
    "rule_categories",
    Base.metadata,
    Column("rule_id", PGUUID(as_uuid=True), ForeignKey("firewall_rules.id", ondelete="CASCADE"), primary_key=True),
    Column("category_id", PGUUID(as_uuid=True), ForeignKey("firewall_categories.id", ondelete="RESTRICT"), primary_key=True, index=True),
)

alias_categories = Table(
    "alias_categories",
    Base.metadata,
    Column("alias_id", PGUUID(as_uuid=True), ForeignKey("firewall_aliases.id", ondelete="CASCADE"), primary_key=True),
    Column("category_id", PGUUID(as_uuid=True), ForeignKey("firewall_categories.id", ondelete="RESTRICT"), primary_key=True, index=True),
)


class FirewallCategory(Base):
    __tablename__ = "firewall_categories"
    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    color: Mapped[str] = mapped_column(String(6), default="")          # six hex digits without '#', lower case; empty = none
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    targets: Mapped[list["OpnsenseHost"]] = relationship("OpnsenseHost", secondary=category_targets)
    groups: Mapped[list["DeviceGroup"]] = relationship("DeviceGroup", secondary=category_groups)
    deployments: Mapped[list["CategoryDeployment"]] = relationship(
        "CategoryDeployment", back_populates="category", cascade="all, delete-orphan"
    )


Index("uq_firewall_categories_name_lower", func.lower(FirewallCategory.name), unique=True)


class CategoryDeployment(Base):
    """Last known deploy result of one category on one host (the status values are those of rule_deployment.py)."""

    __tablename__ = "category_deployments"
    __table_args__ = (UniqueConstraint("category_id", "host_id", name="uq_category_host"),)

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    category_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("firewall_categories.id", ondelete="CASCADE"))
    host_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="CASCADE")
    )
    status: Mapped[str] = mapped_column(String(16))
    message: Mapped[str | None] = mapped_column(String(500), nullable=True)
    opnsense_category_uuid: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_by_opnexus: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    deployed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    revert_deadline: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    previous_payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    last_payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    category: Mapped["FirewallCategory"] = relationship("FirewallCategory", back_populates="deployments")
    host: Mapped["OpnsenseHost"] = relationship("OpnsenseHost")


class CategoryRevision(Base):
    __tablename__ = "category_revisions"

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    category_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("firewall_categories.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    note: Mapped[str] = mapped_column(String(255))
    snapshot: Mapped[dict] = mapped_column(JSON)
