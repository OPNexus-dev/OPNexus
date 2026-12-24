"""Request bodies of the plugin jobs (1.47, B-4). The plugin name and the kind are checked again by the service (``plugin_job_service.check_spec``)."""
import uuid
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

JobKind = Literal["plugin_install", "plugin_remove", "plugin_lock", "plugin_unlock"]


class JobOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    canary_host_id: uuid.UUID | None = None               # written first and alone (with its partner), the rest follows
    wave_size: int | None = Field(default=None, ge=1, le=100)
    pause_after_wave: bool = False                        # the job waits for a person after each wave


class PluginJobSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: JobKind
    plugin: str = Field(min_length=4, max_length=64)
    host_ids: list[uuid.UUID] = Field(min_length=1, max_length=100)
    options: JobOptions | None = None


class PluginJobStart(BaseModel):
    """``preview_token``: the token of the preview the person saw (a changed preview is refused). ``acknowledged_risks``: the codes of the risks the person
    acknowledged; they must be exactly the risks of the preview now (the same rule as for a network change)."""
    model_config = ConfigDict(extra="forbid")
    preview_token: str = Field(min_length=64, max_length=64)      # required (1.47 review L1): a start without the token of the preview skipped the check that the draft is the one that was shown
    acknowledged_risks: list[str] | None = Field(default=None, max_length=20)
    comment: str | None = Field(default=None, max_length=300)
