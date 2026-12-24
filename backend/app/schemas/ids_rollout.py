"""Request bodies of the IDS/IPS roll-out in waves (1.47 B-3b)."""
from __future__ import annotations

import uuid

from pydantic import BaseModel, ConfigDict, Field


class IdsRolloutCreate(BaseModel):
    """A draft for ALL targets of the profile; the waves come from the profile (or the default canary plan) and are frozen in the draft."""
    model_config = ConfigDict(extra="forbid")
    profile_id: uuid.UUID


class IdsRolloutStart(BaseModel):
    """``preview_token``: the token of the preview the person saw. ``acknowledged_risks``: every risk code of the preview. ``confirm_name``: the profile's name, typed, when a
    firewall switches to IPS."""
    model_config = ConfigDict(extra="forbid")
    preview_token: str = Field(min_length=64, max_length=64)
    acknowledged_risks: list[str] | None = Field(default=None, max_length=60)
    confirm_name: str | None = Field(default=None, max_length=200)
    comment: str | None = Field(default=None, max_length=300)
