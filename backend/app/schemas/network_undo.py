"""Answer of the undo plan (1.44 Phase 2, P2-21): the counter-change of one history entry, ready to be sent through the normal change routes."""
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


class NetworkUndoItem(BaseModel):
    kind: str
    action: Literal["add", "set", "del"]
    uuid: str | None = None
    # A "$ref:<row>" in the subnet of a reservation only occurs in a batch (as the batch route reads it).
    fields: dict[str, Any] = Field(default_factory=dict)


class NetworkUndoPlan(BaseModel):
    source: Literal["single", "batch"]
    event_id: str
    host_id: str
    host_name: str
    # When the change that is taken back was made.
    created_at: datetime
    # The name of the batch (empty for a single change).
    label: str = ""
    # A single change has one item; a batch has its items in the order they must run (the batch route takes them as they are).
    items: list[NetworkUndoItem]
    # True when an object comes back that OPNsense deleted together with other things (the alias names of a host override do not come back).
    lossy: bool = False
