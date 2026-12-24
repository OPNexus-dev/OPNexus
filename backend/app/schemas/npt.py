import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.rule import DeployApproval, DeploymentResult  # noqa: F401  (re-exported for routers/npt.py)


class NptCreate(BaseModel):
    """An NPTv6 rule. The prefix rules (IPv6, same length, track interface XOR external prefix) are checked in the router
    (services/npt_prefix.py) so that the answer is a stable error code, not a validator message."""
    description: str = Field(min_length=1, max_length=255)
    interface: str = Field(min_length=1, max_length=64)
    source_net: str = Field(min_length=1, max_length=64)
    destination_net: str = Field(default="", max_length=64)
    trackif: str = Field(default="", max_length=64)
    enabled: bool = True
    log: bool = False
    target_host_ids: list[uuid.UUID] = Field(default_factory=list)
    target_group_ids: list[uuid.UUID] = Field(default_factory=list)
    policy_hierarchy_group_id: uuid.UUID | None = None

    @field_validator("description", "interface", "source_net")
    @classmethod
    def nonblank(cls, value):
        if not value.strip():
            raise ValueError("Feld darf nicht nur Leerzeichen enthalten")
        return value.strip()

    @field_validator("destination_net", "trackif")
    @classmethod
    def stripped(cls, value):
        return value.strip()

    @field_validator("interface", "trackif")
    @classmethod
    def interface_or_role(cls, value):
        from app.services.variables_service import validate_interface_field
        return validate_interface_field(value) if value else value


class NptRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    config_key: str
    description: str
    interface: str
    source_net: str
    destination_net: str
    trackif: str
    enabled: bool
    log: bool
    created_at: datetime
    updated_at: datetime
    target_host_ids: list[uuid.UUID]
    target_group_ids: list[uuid.UUID] = Field(default_factory=list)
    policy_hierarchy_group_id: uuid.UUID | None = None
    effective_host_ids: list[uuid.UUID] = Field(default_factory=list)
    workflow_state: Literal["attention", "pending", "cleanup", "unassigned", "disabled", "draft", "synced"]
    workflow_counts: dict[str, int]
    deployments: list[DeploymentResult]
    rolled_back_at: datetime | None = None          # the last roll-out was taken back (not confirmed in time or by hand) and nothing was rolled out since (list only)


class NptAdopted(NptRead):
    """The answer of "take over a hand-made NPTv6 rule": the rule, and what stays as it is on the firewall (``kept``, e.g. ``["sequence", "categories"]``)."""

    kept: list[str] = Field(default_factory=list)


class NptEdit(NptCreate):
    expected_updated_at: datetime
