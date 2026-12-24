import re
import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.rule import DeployApproval, DeploymentResult  # noqa: F401  (re-exported for routers/categories.py)

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_COLOR = re.compile(r"^[0-9a-fA-F]{6}\Z")


def clean_name(value: str) -> str:
    """A category name as OPNsense takes it (Category.xml: 1 to 64 characters, no comma; the name is what the rules show). No control
    characters, no surrounding blanks. The error text is a developer hint; the person sees the field-level message of the form."""
    value = value.strip()
    if not value:
        raise ValueError("The name must not be blank")
    if "," in value:
        raise ValueError("A category name must not contain a comma (OPNsense joins the categories of a rule with commas)")
    if _CONTROL.search(value):
        raise ValueError("A category name must not contain control characters")
    return value


def clean_color(value: str) -> str:
    """Empty (no colour) or six hex digits; stored in lower case WITHOUT '#' (the way OPNsense stores it). One leading '#' is accepted - the colour
    picker and the OPNsense web interface write it. The hint belongs here, not to a length limit: a length check before this one would answer
    "at most 6 characters" for '#3b82f6' (live finding 4)."""
    value = value.strip()
    if value.startswith("#"):
        value = value[1:]
    if value and not _COLOR.match(value):
        raise ValueError("a colour is six hex digits, with or without a leading '#' (example: 3b82f6), or empty")
    return value.lower()


class CategoryCreate(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    color: str = ""
    target_host_ids: list[uuid.UUID] = Field(default_factory=list)
    target_group_ids: list[uuid.UUID] = Field(default_factory=list)

    @field_validator("name")
    @classmethod
    def _name(cls, value):
        return clean_name(value)

    @field_validator("color")
    @classmethod
    def _color(cls, value):
        return clean_color(value)


class CategoryRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    color: str
    created_at: datetime
    updated_at: datetime
    target_host_ids: list[uuid.UUID]
    target_group_ids: list[uuid.UUID] = Field(default_factory=list)
    effective_host_ids: list[uuid.UUID] = Field(default_factory=list)
    workflow_state: Literal["attention", "pending", "cleanup", "unassigned", "disabled", "draft", "synced"]
    workflow_counts: dict[str, int]
    deployments: list[DeploymentResult]


class CategoryEdit(CategoryCreate):
    expected_updated_at: datetime
