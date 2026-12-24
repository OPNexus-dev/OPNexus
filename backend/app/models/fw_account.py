"""Firewall accounts and groups (the users and groups ON the OPNsense firewalls) as central objects (1.47, B-2a).

NOT the accounts of OPNexus itself (``models/user.py``, ``/api/users``). The identity of an account or a group across firewalls is its NAME: the uuid and the
uid/gid differ on every firewall (the HA sync of the item "Users and Groups" is off by default), so OPNexus looks the name up before every write and keeps the
uuid only as a hint.

**No column holds a secret** (a test goes through the metadata): no password, no hash, no OTP seed, no API key or secret. What is kept of them is a STATE
(``password_state``, ``otp_state``) and who/when, never a value. The SSH keys are PUBLIC keys. ``ssh_keys_managed`` / ``memberships_managed`` say whether OPNexus
sends the keys / the group memberships of the account at all (an adopted account keeps what the firewall has until somebody takes the field over)."""
import uuid
from datetime import date, datetime, timezone

from sqlalchemy import JSON, Boolean, Column, Date, DateTime, ForeignKey, Index, String, Table, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _targets(table: str, owner: str, owner_table: str) -> tuple[Table, Table]:
    return (
        Table(f"{table}_targets", Base.metadata,
              Column(f"{owner}_id", PGUUID(as_uuid=True), ForeignKey(f"{owner_table}.id", ondelete="CASCADE"), primary_key=True),
              Column("host_id", PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="CASCADE"), primary_key=True)),
        Table(f"{table}_device_groups", Base.metadata,
              Column(f"{owner}_id", PGUUID(as_uuid=True), ForeignKey(f"{owner_table}.id", ondelete="CASCADE"), primary_key=True),
              Column("device_group_id", PGUUID(as_uuid=True), ForeignKey("device_groups.id", ondelete="CASCADE"), primary_key=True)),
    )


fw_group_targets, fw_group_device_groups = _targets("fw_group", "group", "fw_groups")
fw_account_targets, fw_account_device_groups = _targets("fw_account", "account", "fw_accounts")

fw_account_groups = Table(
    "fw_account_groups", Base.metadata,
    Column("account_id", PGUUID(as_uuid=True), ForeignKey("fw_accounts.id", ondelete="CASCADE"), primary_key=True),
    Column("group_id", PGUUID(as_uuid=True), ForeignKey("fw_groups.id", ondelete="RESTRICT"), primary_key=True),
)


class FwGroup(Base):
    __tablename__ = "fw_groups"

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(32), unique=True)
    description: Mapped[str] = mapped_column(String(255), default="")
    privileges: Mapped[list] = mapped_column(JSON, default=list)               # sorted right ids
    source_networks: Mapped[str] = mapped_column(String(1024), default="")     # comma separated
    ensure: Mapped[str] = mapped_column(String(8), default="present")          # present | absent (take it off the targets)
    needs_review: Mapped[bool] = mapped_column(Boolean, default=False)
    adopted_from_host_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)

    targets: Mapped[list["OpnsenseHost"]] = relationship("OpnsenseHost", secondary=fw_group_targets)
    groups: Mapped[list["DeviceGroup"]] = relationship("DeviceGroup", secondary=fw_group_device_groups)
    deployments: Mapped[list["FwGroupDeployment"]] = relationship("FwGroupDeployment", back_populates="group", cascade="all, delete-orphan")


Index("uq_fw_groups_name_lower", func.lower(FwGroup.name), unique=True)


class FwAccount(Base):
    __tablename__ = "fw_accounts"

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    username: Mapped[str] = mapped_column(String(32), unique=True)
    full_name: Mapped[str] = mapped_column(String(255), default="")            # OPNsense ``descr``
    email: Mapped[str] = mapped_column(String(255), default="")
    comment: Mapped[str] = mapped_column(String(1024), default="")
    disabled: Mapped[bool] = mapped_column(Boolean, default=False)
    expires: Mapped[date | None] = mapped_column(Date, nullable=True)
    shell: Mapped[str] = mapped_column(String(64), default="")
    privileges: Mapped[list] = mapped_column(JSON, default=list)               # the direct rights, sorted ids
    admin_group: Mapped[bool] = mapped_column(Boolean, default=False)          # member of the system group ``admins``
    memberships_managed: Mapped[bool] = mapped_column(Boolean, default=True)
    ssh_keys_managed: Mapped[bool] = mapped_column(Boolean, default=True)
    ssh_keys: Mapped[list] = mapped_column(JSON, default=list)                 # PUBLIC keys, one line each
    ensure: Mapped[str] = mapped_column(String(8), default="present")
    needs_review: Mapped[bool] = mapped_column(Boolean, default=False)
    adopted_from_host_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)

    targets: Mapped[list["OpnsenseHost"]] = relationship("OpnsenseHost", secondary=fw_account_targets)
    groups: Mapped[list["DeviceGroup"]] = relationship("DeviceGroup", secondary=fw_account_device_groups)
    member_of: Mapped[list["FwGroup"]] = relationship("FwGroup", secondary=fw_account_groups)
    deployments: Mapped[list["FwAccountDeployment"]] = relationship("FwAccountDeployment", back_populates="account", cascade="all, delete-orphan")


Index("uq_fw_accounts_username_lower", func.lower(FwAccount.username), unique=True)


class FwGroupDeployment(Base):
    """Last known deploy result of one group on one firewall (the status values are those of rule_deployment.py)."""

    __tablename__ = "fw_group_deployments"
    __table_args__ = (UniqueConstraint("fw_group_id", "host_id", name="uq_fw_group_host"),)

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    fw_group_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("fw_groups.id", ondelete="CASCADE"))
    host_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="CASCADE"))
    status: Mapped[str] = mapped_column(String(16))
    message: Mapped[str | None] = mapped_column(String(500), nullable=True)
    opnsense_fw_group_uuid: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ensure: Mapped[str] = mapped_column(String(8), default="present", server_default="present")
    deployed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    revert_deadline: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    previous_payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    last_payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # what the guard saw right before the write (the number of human administrators, the management rights), so that the confirmation can check that nothing was lost
    guard_before: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # A hand-made deviation seen at the last reading of the firewall (the check, the comparison): the names of the fields whose live value differs from what OPNexus
    # rolled out last (``last_payload``); empty/None = none seen. ONE answer for the list, the rollout tab and the comparison (``fw_account_service.drift_of``).
    drift_fields: Mapped[list | None] = mapped_column(JSON, nullable=True)
    drift_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    group: Mapped["FwGroup"] = relationship("FwGroup", back_populates="deployments")
    host: Mapped["OpnsenseHost"] = relationship("OpnsenseHost")


class FwAccountDeployment(Base):
    __tablename__ = "fw_account_deployments"
    __table_args__ = (UniqueConstraint("fw_account_id", "host_id", name="uq_fw_account_host"),)

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    fw_account_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("fw_accounts.id", ondelete="CASCADE"))
    host_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="CASCADE"))
    status: Mapped[str] = mapped_column(String(16))
    message: Mapped[str | None] = mapped_column(String(500), nullable=True)
    opnsense_fw_account_uuid: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ensure: Mapped[str] = mapped_column(String(8), default="present", server_default="present")
    deployed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    revert_deadline: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    previous_payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    last_payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # what the guard saw right before the write (the number of human administrators, the management rights), so that the confirmation can check that nothing was lost
    guard_before: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # the STATE of the secrets on that firewall (never a value): who set the password and when, whether an OTP is set
    password_state: Mapped[str] = mapped_column(String(16), default="unknown", server_default="unknown")      # unknown | scrambled | set | reset_required
    password_set_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    password_set_by: Mapped[str | None] = mapped_column(String(150), nullable=True)
    otp_state: Mapped[str] = mapped_column(String(16), default="unknown", server_default="unknown")           # unknown | set | none
    otp_set_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # A hand-made deviation seen at the last reading of the firewall (the check, the comparison): the names of the fields whose live value differs from what OPNexus
    # rolled out last (``last_payload``); empty/None = none seen. ONE answer for the list, the rollout tab and the comparison (``fw_account_service.drift_of``).
    drift_fields: Mapped[list | None] = mapped_column(JSON, nullable=True)
    drift_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    account: Mapped["FwAccount"] = relationship("FwAccount", back_populates="deployments")
    host: Mapped["OpnsenseHost"] = relationship("OpnsenseHost")


class FwGroupRevision(Base):
    __tablename__ = "fw_group_revisions"

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    group_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("fw_groups.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    note: Mapped[str] = mapped_column(String(255))
    snapshot: Mapped[dict] = mapped_column(JSON)


class FwAccountRevision(Base):
    __tablename__ = "fw_account_revisions"

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("fw_accounts.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    note: Mapped[str] = mapped_column(String(255))
    snapshot: Mapped[dict] = mapped_column(JSON)


class FwSecretTicket(Base):
    """The permission of ONE person to run ONE secret action (a password, an OTP seed or an API key) of ONE account on chosen firewalls (1.47, B-2c).

    Under the four-eyes duty a secret action never runs as a stored call (the answer of the call would go to the approver, or the secret would have to be kept):
    an approver approves the REQUEST for a ticket (``fw_accounts.secret_ticket``), the ticket belongs to the person who asked, is valid for an hour and is used up by
    the first secret action that fits it. **It holds no secret**: the action, the firewalls, who, until when."""

    __tablename__ = "fw_secret_tickets"
    __table_args__ = (Index("ix_fw_secret_tickets_owner_account", "owner_id", "account_id"),)

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("fw_accounts.id", ondelete="CASCADE"))
    action: Mapped[str] = mapped_column(String(16))                                      # password | otp | api_key
    host_ids: Mapped[list] = mapped_column(JSON, default=list)                          # the firewalls the person may act on (ids as text)
    owner_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("admin_users.id", ondelete="CASCADE"))
    approval_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), ForeignKey("approval_requests.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
