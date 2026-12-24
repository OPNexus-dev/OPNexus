"""Request and answer bodies of the firewall accounts and groups (1.47, B-2a). No body of the central objects carries a secret: a password, an OTP seed or an API key
is never a field of an account or a group (the actions of B-2b have their own bodies at the end of this file, with ``SecretStr`` fields). A value that does not fit is
refused by the router with a stable code and NEVER echoed."""
import uuid
from datetime import date, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from app.schemas.rule import DeploymentResult  # noqa: F401  (re-exported for the routers)


class FwGroupCreate(BaseModel):
    name: str = Field(min_length=1, max_length=32)
    description: str = Field(default="", max_length=255)
    privileges: list[str] = Field(default_factory=list, max_length=300)
    source_networks: list[str] = Field(default_factory=list, max_length=50)
    target_host_ids: list[uuid.UUID] = Field(default_factory=list)
    target_group_ids: list[uuid.UUID] = Field(default_factory=list)

    @field_validator("name", "description")
    @classmethod
    def stripped(cls, value):
        return value.strip()


class FwGroupEdit(FwGroupCreate):
    expected_updated_at: datetime


class FwAccountCreate(BaseModel):
    username: str = Field(min_length=1, max_length=150)
    full_name: str = Field(default="", max_length=255)
    email: str = Field(default="", max_length=255)
    comment: str = Field(default="", max_length=1024)
    disabled: bool = False
    expires: date | None = None
    shell: str = Field(default="", max_length=64)
    privileges: list[str] = Field(default_factory=list, max_length=300)
    admin_group: bool = False
    memberships_managed: bool = True
    ssh_keys_managed: bool = True
    ssh_keys: list[str] = Field(default_factory=list, max_length=40)
    group_ids: list[uuid.UUID] = Field(default_factory=list)
    ensure: Literal["present", "absent"] = "present"
    target_host_ids: list[uuid.UUID] = Field(default_factory=list)
    target_group_ids: list[uuid.UUID] = Field(default_factory=list)

    @field_validator("username", "full_name", "email", "shell")
    @classmethod
    def stripped(cls, value):
        return value.strip()


class FwAccountEdit(FwAccountCreate):
    expected_updated_at: datetime


class FwDeploymentRead(DeploymentResult):
    """A deployment of an account or a group: what ``DeploymentResult`` says plus the hand-made deviation seen at the last reading (U1: one answer for list and tab)."""
    drift_fields: list[str] = Field(default_factory=list)
    drift_checked_at: datetime | None = None


class FwGroupRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    description: str
    privileges: list[str]
    source_networks: list[str]
    ensure: str
    needs_review: bool
    adopted_from_host_id: uuid.UUID | None = None
    created_at: datetime
    updated_at: datetime
    target_host_ids: list[uuid.UUID]
    target_group_ids: list[uuid.UUID] = Field(default_factory=list)
    effective_host_ids: list[uuid.UUID] = Field(default_factory=list)
    member_count: int = 0                 # central accounts that are a member
    workflow_state: Literal["attention", "pending", "cleanup", "unassigned", "disabled", "draft", "drift", "synced", "removing"]
    workflow_counts: dict[str, int]
    deployments: list[FwDeploymentRead]


class SshKeyRead(BaseModel):
    type: str
    fingerprint: str
    comment: str


class FwAccountDeploymentRead(FwDeploymentRead):
    password_state: str = "unknown"
    password_set_at: datetime | None = None
    password_set_by: str | None = None
    otp_state: str = "unknown"
    otp_set_at: datetime | None = None
    ensure: str = "present"


class FwAccountRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    username: str
    full_name: str
    email: str
    comment: str
    disabled: bool
    expires: date | None = None
    shell: str
    privileges: list[str]
    admin_group: bool
    memberships_managed: bool
    ssh_keys_managed: bool
    ssh_keys: list[SshKeyRead]
    group_ids: list[uuid.UUID]
    ensure: str
    needs_review: bool
    adopted_from_host_id: uuid.UUID | None = None
    created_at: datetime
    updated_at: datetime
    target_host_ids: list[uuid.UUID]
    target_group_ids: list[uuid.UUID] = Field(default_factory=list)
    effective_host_ids: list[uuid.UUID] = Field(default_factory=list)
    workflow_state: Literal["attention", "pending", "cleanup", "unassigned", "disabled", "draft", "drift", "synced", "removing"]
    workflow_counts: dict[str, int]
    deployments: list[FwAccountDeploymentRead]
    personal_hidden: bool = False          # the e-mail address and the note are left out because the caller may only read (needs accounts.write)


class FwDeploy(BaseModel):
    """A rollout: the token of the preview the person looked at, the risks they confirmed (by code), an optional wave (a subset of the targets)."""
    preview_token: str | None = Field(default=None, min_length=64, max_length=64)
    comment: str | None = Field(default=None, max_length=500)
    host_ids: list[uuid.UUID] | None = Field(default=None, max_length=500)
    acknowledged_risks: list[str] | None = Field(default=None, max_length=100)


class FwRemove(BaseModel):
    preview_token: str = Field(min_length=64, max_length=64)
    acknowledged_risks: list[str] | None = Field(default=None, max_length=100)


class FwHostsAction(BaseModel):
    """scramble the password / remove the OTP on these firewalls (each must have the account deployed)."""
    host_ids: list[uuid.UUID] = Field(min_length=1, max_length=500)
    acknowledged_risks: list[str] | None = Field(default=None, max_length=100)


class FwKeyRevoke(BaseModel):
    key_ref: str = Field(min_length=1, max_length=128)


class FwAdopt(BaseModel):
    host_id: uuid.UUID
    kind: Literal["user", "group"]
    name: str = Field(min_length=1, max_length=320)


class FwAdoptAll(BaseModel):
    host_id: uuid.UUID


# ── The actions that carry a secret (1.47, B-2b/B-2c). A secret is a ``SecretStr``: it does not show in a repr or in a log of the model. ────────────────────────────────

class FwSecretTicketRequest(BaseModel):
    """Ask for the ticket of one secret action on these firewalls (the four-eyes duty; the ticket holds no secret)."""
    action: Literal["password", "otp", "api_key"]
    host_ids: list[uuid.UUID] = Field(min_length=1, max_length=500)


class FwSetPassword(BaseModel):
    current_password: SecretStr = Field(default=SecretStr(""), max_length=1024)      # the person's OWN OPNexus password (empty for a single sign-on account)
    host_ids: list[uuid.UUID] = Field(min_length=1, max_length=500)
    password: SecretStr = Field(min_length=1, max_length=1024)                      # the new firewall password: in this call only
    acknowledged_risks: list[str] = Field(default_factory=list, max_length=20)      # risk codes the person confirmed (a role of the HA sync that could not be read)


class FwNewOtp(BaseModel):
    current_password: SecretStr = Field(default=SecretStr(""), max_length=1024)
    host_ids: list[uuid.UUID] = Field(min_length=1, max_length=500)
    issuer: str = Field(default="OPNsense", max_length=64)
    acknowledged_risks: list[str] = Field(default_factory=list, max_length=20)


class FwNewApiKey(BaseModel):
    current_password: SecretStr = Field(default=SecretStr(""), max_length=1024)
