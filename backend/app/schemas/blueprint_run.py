"""Request shapes of the set-up run (R20, docs/DESIGN-BLUEPRINT.md section 14). The answers are plain dicts built by
``services/blueprint_run_service.run_view`` (the shape ``frontend/lib/blueprints.ts`` calls ``BlueprintRun``)."""
import uuid
from typing import Literal

from pydantic import BaseModel, Field


class RunCreate(BaseModel):
    host_id: uuid.UUID
    blueprint_id: uuid.UUID


class RunStart(BaseModel):
    """What the person looked at (``preview_token``) and, for a sure finding of the management check, the two things that prove they
    meant it: the tick and the firewall's name typed out (the way back into a new firewall is often only the console)."""
    preview_token: str = Field(min_length=64, max_length=64)
    acknowledge_management_risk: bool = False
    confirm_name: str = Field(default="", max_length=120)
    comment: str = Field(default="", max_length=500)


class RunAbort(BaseModel):
    """``keep``: what is confirmed stays and the firewall stays a member. ``remove``: take everything this run rolled out back off the
    firewall and end the membership. Taking a rule off can cost the way in: a sure finding needs the tick (R12)."""
    mode: Literal["keep", "remove"] = "keep"
    acknowledge_management_risk: bool = False
