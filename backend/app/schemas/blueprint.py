"""Blueprint request and response shapes (R20, docs/DESIGN-BLUEPRINT.md sections 5, 6 and 14)."""
import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.services import diagnostics_service

ANNOTATION_KINDS = ("network", "address", "port", "text", "interface")
MAX_ANNOTATIONS = 200
MAX_PROBES = 10   # the same ceiling as the probes of a rollout plan (services/rollout_health.MAX_PROBES)


class Annotation(BaseModel):
    """A note on one variable or role of the derived schema. ``example`` is only ever shown as placeholder text in the form;
    it is never used as a value."""
    model_config = ConfigDict(extra="forbid")

    label: str = Field(default="", max_length=80)
    help: str = Field(default="", max_length=300)
    kind: Literal["network", "address", "port", "text", "interface"] | None = None
    example: str = Field(default="", max_length=80)
    required: bool = False   # only a role (IF_*) can be required


class ProbeIn(BaseModel):
    """A reachability probe run FROM the new firewall at the end of a run (same target rules as the host diagnostics)."""
    type: Literal["ping", "tcp"]
    target: str = Field(min_length=1, max_length=253, pattern=diagnostics_service.TARGET.pattern.replace("\\Z", "$"))   # pydantic's own regex engine has no \Z; its "$" is the very end
    port: int | None = Field(default=None, ge=1, le=65535)

    @model_validator(mode="after")
    def _port_only_for_tcp(self):
        if (self.type == "tcp") != (self.port is not None):
            raise ValueError("port_required_for_tcp_only")
        return self


class OptionsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    probes: list[ProbeIn] = Field(default_factory=list, max_length=MAX_PROBES)
    reference_host_id: uuid.UUID | None = None   # the host whose rule order the new firewall follows (7.3)


class BlueprintWrite(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)
    group_ids: list[uuid.UUID] = Field(default_factory=list, max_length=50)
    hierarchy_group_id: uuid.UUID | None = None
    annotations: dict[str, Annotation] = Field(default_factory=dict, max_length=MAX_ANNOTATIONS)
    options: OptionsIn = Field(default_factory=OptionsIn)

    @field_validator("name")
    @classmethod
    def _clean_name(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("name_required")
        return value.strip()


class BlueprintUpdate(BlueprintWrite):
    expected_version: str | None = Field(default=None, max_length=32)   # R23: the ``version`` of the blueprint this editor was filled from


class GroupRef(BaseModel):
    id: uuid.UUID
    name: str


class BlueprintRead(BaseModel):
    id: uuid.UUID
    name: str
    description: str
    group_ids: list[uuid.UUID]
    groups: list[GroupRef]
    hierarchy_group_id: uuid.UUID | None
    hierarchy_group_name: str | None
    annotations: dict[str, dict]
    options: dict
    created_by: str
    created_at: datetime
    updated_at: datetime
    version: str
