"""NPTv6 (IPv6 prefix translation, OPNsense ``firewall/npt``) as a central object (1.47, B-6).

The same shape as the 1:1 NAT rule (one_to_one.py, one_to_one_deployment.py, one_to_one_target.py and the group/revision tables of policy.py),
kept in one module because it is new: the rule, its target firewalls and groups, its deployment per firewall and its revisions."""
import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, Column, DateTime, ForeignKey, String, Table, UniqueConstraint
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.config_key import config_key_column, register_config_key

npt_targets = Table(
    "npt_targets",
    Base.metadata,
    Column("npt_id", PGUUID(as_uuid=True), ForeignKey("npt_rules.id", ondelete="CASCADE"), primary_key=True),
    Column("host_id", PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="CASCADE"), primary_key=True),
)

npt_groups = Table(
    "npt_groups",
    Base.metadata,
    Column("npt_id", PGUUID(as_uuid=True), ForeignKey("npt_rules.id", ondelete="CASCADE"), primary_key=True),
    Column("group_id", PGUUID(as_uuid=True), ForeignKey("device_groups.id", ondelete="CASCADE"), primary_key=True),
)


class NptRule(Base):
    __tablename__ = "npt_rules"

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    config_key: Mapped[str] = config_key_column()
    description: Mapped[str] = mapped_column(String(255))
    interface: Mapped[str] = mapped_column(String(64))
    source_net: Mapped[str] = mapped_column(String(64))                       # the internal prefix (or a {{VARIABLE}})
    destination_net: Mapped[str] = mapped_column(String(64), default="")      # the external prefix; empty with trackif or the interface's own address
    trackif: Mapped[str] = mapped_column(String(64), default="")              # the interface whose delegated prefix is the external one (or a role)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    log: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )
    policy_hierarchy_group_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("policy_hierarchy_groups.id", ondelete="SET NULL"), nullable=True
    )

    targets: Mapped[list["OpnsenseHost"]] = relationship("OpnsenseHost", secondary=npt_targets)
    groups: Mapped[list["DeviceGroup"]] = relationship("DeviceGroup", secondary=npt_groups)
    deployments: Mapped[list["NptDeployment"]] = relationship(
        "NptDeployment", back_populates="npt", cascade="all, delete-orphan"
    )


register_config_key(NptRule, "npt")


class NptDeployment(Base):
    """Last known deploy result of one NPTv6 rule on one host (the status values are those of rule_deployment.py)."""

    __tablename__ = "npt_deployments"
    __table_args__ = (UniqueConstraint("npt_id", "host_id", name="uq_npt_host"),)

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    npt_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("npt_rules.id", ondelete="CASCADE"))
    host_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="CASCADE")
    )
    status: Mapped[str] = mapped_column(String(16))
    message: Mapped[str | None] = mapped_column(String(500), nullable=True)
    opnsense_npt_uuid: Mapped[str | None] = mapped_column(String(64), nullable=True)
    deployed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    revert_deadline: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    previous_payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    last_payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    npt: Mapped["NptRule"] = relationship("NptRule", back_populates="deployments")
    host: Mapped["OpnsenseHost"] = relationship("OpnsenseHost")


class NptRevision(Base):
    __tablename__ = "npt_revisions"

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    npt_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("npt_rules.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    note: Mapped[str] = mapped_column(String(255))
    snapshot: Mapped[dict] = mapped_column(JSON)
