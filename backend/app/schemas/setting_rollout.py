"""Request bodies of the settings roll-out (1.47, A-13). The service checks kind, key and fields again (``setting_rollout_service.check_target``)."""
import uuid
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class RolloutOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    canary_host_id: uuid.UUID | None = None                 # written first and alone (with its partner); default: the first firewall where something changes
    wave_size: int | None = Field(default=None, ge=1, le=100)
    confirm_minutes: int | None = Field(default=None, ge=1, le=60)       # how long a wave waits for a decision before it is taken back (default 10)


class RolloutSpec(BaseModel):
    """``mode`` apply: put ``desired`` (typed) or the setting of ``reference_host_id`` on ``host_ids``; remove: take the row ``key`` away on ``host_ids``."""
    model_config = ConfigDict(extra="forbid")
    kind: Literal["tunable", "syslog_destination"]
    key: str = Field(min_length=1, max_length=200)
    mode: Literal["apply", "remove"]
    desired: dict[str, str] | None = None
    reference_host_id: uuid.UUID | None = None
    host_ids: list[uuid.UUID] = Field(min_length=1, max_length=100)
    options: RolloutOptions | None = None


class RolloutStart(BaseModel):
    """``preview_token``: the token of the preview the person saw. ``acknowledged_risks``: the codes of the risks the person acknowledged; they must be exactly the
    risks of the preview now (the rule of a single network change)."""
    model_config = ConfigDict(extra="forbid")
    preview_token: str = Field(min_length=64, max_length=64)      # required (1.47 review L1): a start without the token of the preview skipped the check that the draft is the one that was shown
    acknowledged_risks: list[str] | None = Field(default=None, max_length=30)
    comment: str | None = Field(default=None, max_length=300)
