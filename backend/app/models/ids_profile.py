"""IDS/IPS profiles as a central object (1.47, B-3a).

A profile describes the whole IDS state of a firewall (on/off, IDS or IPS mode, interfaces, rule sets, policies, user rules, exceptions). It has target firewalls
and groups (like NPT), one deployment per firewall and revisions. One firewall follows AT MOST ONE profile (IDS is a single object per firewall): the unique
``host_id`` of ``ids_profile_deployments`` is table-wide. Design: docs/PLAN-1.47-DESIGN-B3.md section 2.

Kept in one module: the profile, its targets and groups, its deployment per firewall and its revisions. The download token of the rule sets is NEVER stored here
(``token_set`` only says that one is set; the value lives in a file, S12)."""
import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, Column, DateTime, ForeignKey, Index, Integer, String, Table, Text, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.config_key import config_key_column, register_config_key

ids_profile_targets = Table(
    "ids_profile_targets",
    Base.metadata,
    Column("profile_id", PGUUID(as_uuid=True), ForeignKey("ids_profiles.id", ondelete="CASCADE"), primary_key=True),
    Column("host_id", PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="CASCADE"), primary_key=True),
)

ids_profile_groups = Table(
    "ids_profile_groups",
    Base.metadata,
    Column("profile_id", PGUUID(as_uuid=True), ForeignKey("ids_profiles.id", ondelete="CASCADE"), primary_key=True),
    Column("group_id", PGUUID(as_uuid=True), ForeignKey("device_groups.id", ondelete="CASCADE"), primary_key=True),
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


class IdsProfile(Base):
    __tablename__ = "ids_profiles"

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    config_key: Mapped[str] = config_key_column()
    name: Mapped[str] = mapped_column(String(120), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)                     # IDS on or off
    mode: Mapped[str] = mapped_column(String(4), default="ids")                      # "ids" (pcap, passive) | "ips" (netmap or divert, can drop)
    ips_engine: Mapped[str] = mapped_column(String(8), default="netmap")             # "netmap" | "divert" (only used with mode "ips")
    interfaces: Mapped[list] = mapped_column(JSON, default=list)                     # identifiers (lan, opt1) or one role {{IF_NAME}} each
    promisc: Mapped[bool] = mapped_column(Boolean, default=False)
    homenet: Mapped[list] = mapped_column(JSON, default=list)                        # CIDR list; empty = the firewall's default
    mpm_algo: Mapped[str] = mapped_column(String(32), default="")                    # empty = keep what the firewall has
    detect_profile: Mapped[str] = mapped_column(String(32), default="")
    logging: Mapped[dict] = mapped_column(JSON, default=dict)                        # syslog, syslog_eve, alert_logrotate, alert_save_logs, log_payload
    rulesets: Mapped[list] = mapped_column(JSON, default=list)                       # file names, sorted
    schedule: Mapped[dict] = mapped_column(JSON, default=dict)                       # the download plan (services/ids_download_plan.py): empty = the profile does not manage the update job; else hour, minute, stagger, canary earlier, token property
    policies: Mapped[list] = mapped_column(JSON, default=list)
    user_rules: Mapped[list] = mapped_column(JSON, default=list)
    overrides: Mapped[list] = mapped_column(JSON, default=list)
    probes: Mapped[list] = mapped_column(JSON, default=list)                         # like rollout_plans.gate_probes: ping/TCP probes from the firewall while observing
    observe_seconds: Mapped[int] = mapped_column(Integer, default=180)
    waves: Mapped[list] = mapped_column(JSON, default=list)                          # waves of a roll-out over several firewalls (services/ids_waves.py): [{label, host_ids, group_ids, soak_minutes}]; empty = the default canary plan
    token_set: Mapped[bool] = mapped_column(Boolean, default=False)                  # S12: a download token is set (the value is never in the database)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)

    targets: Mapped[list["OpnsenseHost"]] = relationship("OpnsenseHost", secondary=ids_profile_targets)
    groups: Mapped[list["DeviceGroup"]] = relationship("DeviceGroup", secondary=ids_profile_groups)
    deployments: Mapped[list["IdsProfileDeployment"]] = relationship(
        "IdsProfileDeployment", back_populates="profile", cascade="all, delete-orphan"
    )


Index("uq_ids_profiles_name_lower", func.lower(IdsProfile.name), unique=True)
register_config_key(IdsProfile, "ids")


class IdsProfileDeployment(Base):
    """What OPNexus last wrote to one firewall for its profile. ``host_id`` is unique over the WHOLE table: a firewall follows one profile only.

    ``previous_payload``: the state read live right before the write (the old profile, what the revert writes back). ``original_payload``: set once, at the first
    write of OPNexus to this firewall (``remove`` with ``restore=original``). ``item_uuids``: ``{"policies": {key: uuid}, "user_rules": {key: uuid}}``,
    different on every firewall. ``observe``: the reachability check after the write (``state`` running|passed|failed)."""

    __tablename__ = "ids_profile_deployments"
    __table_args__ = (UniqueConstraint("host_id", name="uq_ids_profile_deployment_host"),)

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    profile_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("ids_profiles.id", ondelete="CASCADE"))
    host_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="CASCADE"))
    status: Mapped[str] = mapped_column(String(16))
    message: Mapped[str | None] = mapped_column(String(500), nullable=True)
    deployed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    revert_deadline: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    previous_payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    original_payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    last_payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    item_uuids: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    observe: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    shape: Mapped[str | None] = mapped_column(String(8), nullable=True)               # "mode" (26.1 and later) | "ips" (up to 25.7): the field form the firewall speaks

    profile: Mapped["IdsProfile"] = relationship("IdsProfile", back_populates="deployments")
    host: Mapped["OpnsenseHost"] = relationship("OpnsenseHost")

    @property
    def ids_profile_id(self) -> uuid.UUID:
        """``audit_service.tracked_rollback("ids_profile")`` finds the object of a deployment by ``<kind>_id``."""
        return self.profile_id

    @property
    def opnsense_ids_profile_uuid(self) -> None:
        """An IDS profile has no single object on the firewall (settings, rule sets, policies...): the audit mapping and ``tracked_rollback`` ask for a uuid, there is none."""
        return None


class IdsProfileRevision(Base):
    __tablename__ = "ids_profile_revisions"

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    profile_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("ids_profiles.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    note: Mapped[str] = mapped_column(String(255))
    snapshot: Mapped[dict] = mapped_column(JSON)
