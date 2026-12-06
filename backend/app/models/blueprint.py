"""Blueprints (R20, docs/DESIGN-BLUEPRINT.md section 5).

A blueprint is a small object that points at existing things: device groups (0..n) and at most one policy-hierarchy group.
It does not copy any rule, alias or NAT entry; what a host gets follows from its membership, as it always did. The blueprint
adds annotations for the variable and role schema (the schema itself is derived from the objects) and a few options.

``BlueprintRun`` / ``BlueprintRunItem`` hold the set-up of one new firewall from a blueprint (the run itself is built in a later
package; the tables are created together with the blueprint so the migration is one step).
"""
import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, Column, DateTime, ForeignKey, Index, Integer, String, Table, Text, text
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base

# A run in one of these states holds its host (one open run per host).
OPEN_RUN_STATUSES = ("draft", "ready", "running", "awaiting_confirm", "verifying")


def _now() -> datetime:
    return datetime.now(timezone.utc)


blueprint_groups = Table(
    "blueprint_groups", Base.metadata,
    Column("blueprint_id", PGUUID(as_uuid=True), ForeignKey("blueprints.id", ondelete="CASCADE"), primary_key=True),
    # RESTRICT: a device group a blueprint names cannot disappear from under it (the group routers refuse first, with a clear code).
    Column("group_id", PGUUID(as_uuid=True), ForeignKey("device_groups.id", ondelete="RESTRICT"), primary_key=True),
)


class Blueprint(Base):
    __tablename__ = "blueprints"

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")
    hierarchy_group_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("policy_hierarchy_groups.id", ondelete="RESTRICT"), nullable=True)
    # {NAME: {label, help, kind, required, example}}: notes for the variable/role schema, which is derived from the objects.
    annotations: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    # {probes: [{type: ping|tcp, target, port}], reference_host_id: uuid|None}
    options: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_by: Mapped[str] = mapped_column(String(150))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    # Also the edit mark of R23: stamped on every save, even one that only changes the group list.
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)

    groups: Mapped[list["DeviceGroup"]] = relationship(  # noqa: F821
        "DeviceGroup", secondary=blueprint_groups, lazy="selectin", order_by="DeviceGroup.name")
    hierarchy_group: Mapped["PolicyHierarchyGroup | None"] = relationship("PolicyHierarchyGroup", lazy="selectin")  # noqa: F821


class BlueprintRun(Base):
    __tablename__ = "blueprint_runs"
    __table_args__ = (
        # At most one open run per host.
        Index("uq_blueprint_runs_open_host", "host_id", unique=True,
              postgresql_where=text("status IN ('draft','ready','running','awaiting_confirm','verifying')")),
    )

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    blueprint_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("blueprints.id", ondelete="SET NULL"), nullable=True)
    blueprint_name: Mapped[str] = mapped_column(String(120))
    snapshot: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)   # frozen at the start: groups, hierarchy group, annotations, object list
    host_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="SET NULL"), nullable=True)
    host_name: Mapped[str] = mapped_column(String(120))
    # draft | ready | running | awaiting_confirm | verifying | succeeded | cancelled | failed
    status: Mapped[str] = mapped_column(String(20))
    stage: Mapped[int] = mapped_column(Integer, default=0)
    chunk: Mapped[int] = mapped_column(Integer, default=0)
    preview_token: Mapped[str | None] = mapped_column(String(64), nullable=True)
    management_ack: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    approval: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    started_by: Mapped[str | None] = mapped_column(String(150), nullable=True)
    started_by_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    created_by: Mapped[str] = mapped_column(String(150))
    revision: Mapped[int] = mapped_column(Integer, default=0)   # optimistic lock, like RolloutRun.revision
    detail: Mapped[dict | None] = mapped_column(JSON, nullable=True)   # {code, params} for a pause or an error
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class BlueprintRunItem(Base):
    __tablename__ = "blueprint_run_items"

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    run_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("blueprint_runs.id", ondelete="CASCADE"), index=True)
    stage: Mapped[int] = mapped_column(Integer)
    position: Mapped[int] = mapped_column(Integer)
    kind: Mapped[str] = mapped_column(String(24))
    object_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True))   # polymorphic, no foreign key (like the audit trail)
    object_label: Mapped[str] = mapped_column(String(255))
    content_hash: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(16))   # create | link | unchanged | not_applicable | manual
    status: Mapped[str] = mapped_column(String(16))   # queued | pushed | confirmed | linked | skipped | failed | reverted
    reason: Mapped[dict | None] = mapped_column(JSON, nullable=True)   # {code, params}
    chunk: Mapped[int | None] = mapped_column(Integer, nullable=True)
    pushed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
