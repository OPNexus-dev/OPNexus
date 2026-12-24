"""IDS/IPS profiles (1.47 B-3). The create and edit bodies are loose on purpose: ``services/ids_profile_validate.normalize`` decides, so every refusal is a stable
422 IDS_PROFILE_INVALID with the field and a reason word, not a validator message."""
import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class IdsProfileCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)
    enabled: bool = True
    mode: Literal["ids", "ips"] = "ids"
    ips_engine: Literal["netmap", "divert"] = "netmap"
    interfaces: list[str] = Field(default_factory=list)
    promisc: bool = False
    homenet: list[str] = Field(default_factory=list)
    mpm_algo: str = ""
    detect_profile: str = ""
    logging: dict[str, Any] = Field(default_factory=dict)
    rulesets: list[str] = Field(default_factory=list)
    policies: list[dict[str, Any]] = Field(default_factory=list)
    user_rules: list[dict[str, Any]] = Field(default_factory=list)
    overrides: list[dict[str, Any]] = Field(default_factory=list)
    probes: list[dict[str, Any]] = Field(default_factory=list)
    observe_seconds: int = 180
    schedule: dict[str, Any] = Field(default_factory=dict)
    waves: list[dict[str, Any]] = Field(default_factory=list)
    target_host_ids: list[uuid.UUID] = Field(default_factory=list)
    target_group_ids: list[uuid.UUID] = Field(default_factory=list)


class IdsProfileEdit(IdsProfileCreate):
    expected_updated_at: datetime


class IdsDeploymentResult(BaseModel):
    host_id: uuid.UUID
    host_name: str
    status: str
    message: str | None = None
    revert_deadline: datetime | None = None
    confirmed_at: datetime | None = None
    undone: bool = False                       # the state of this row is the result of a confirmed undo: a second undo is refused
    observe_state: str | None = None
    observe_reason: str | None = None
    observe_elapsed: int | None = None
    observe_seconds: int | None = None
    rolled_back_reason: str | None = None
    rolled_back_at: datetime | None = None
    rolled_back_detail: str | None = None
    job_id: uuid.UUID | None = None
    wave: int | None = None


class IdsProfileRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    config_key: str
    name: str
    description: str
    enabled: bool
    mode: str
    ips_engine: str
    interfaces: list[str]
    promisc: bool
    homenet: list[str]
    mpm_algo: str
    detect_profile: str
    logging: dict[str, Any]
    rulesets: list[str]
    policies: list[dict[str, Any]]
    user_rules: list[dict[str, Any]]
    overrides: list[dict[str, Any]]
    probes: list[dict[str, Any]]
    observe_seconds: int
    schedule: dict[str, Any]
    waves: list[dict[str, Any]]
    token_set: bool
    created_at: datetime
    updated_at: datetime
    target_host_ids: list[uuid.UUID]
    target_group_ids: list[uuid.UUID] = Field(default_factory=list)
    effective_host_ids: list[uuid.UUID] = Field(default_factory=list)
    workflow_state: Literal["attention", "pending", "cleanup", "unassigned", "disabled", "draft", "synced"]
    workflow_counts: dict[str, int]
    deployments: list[IdsDeploymentResult]


class IdsDeployRequest(BaseModel):
    """``host_id``: the firewall to roll out to (one at a time). ``acknowledged_risks``: the risk codes of the target check the person was shown.
    ``confirm_name``: the profile name typed by the person, needed when the firewall is switched from IDS to IPS."""
    host_id: uuid.UUID | None = None
    preview_token: str | None = None
    acknowledged_risks: list[str] = Field(default_factory=list, max_length=40)
    confirm_name: str | None = Field(default=None, max_length=120)
    comment: str | None = Field(default=None, max_length=500)


class IdsTokenRequest(BaseModel):
    preview_token: str
    acknowledged_risks: list[str] = Field(default_factory=list, max_length=40)


class IdsRemoveRequest(IdsTokenRequest):
    restore: Literal["keep", "original"] = "keep"


class IdsAdoptRequest(BaseModel):
    host_id: uuid.UUID
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)


class IdsLinkRequest(BaseModel):
    host_id: uuid.UUID


class IdsConfirmRequest(BaseModel):
    host_id: uuid.UUID | None = None


class IdsTokenSet(BaseModel):
    """The download token of the rule sources: write-only, one line, no spaces."""
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=8, max_length=512, pattern=r"^[\x21-\x7e]+$")
