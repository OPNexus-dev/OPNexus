import uuid
from datetime import datetime

from pydantic import BaseModel

from app.schemas.gateway import GatewayHealth


class DashboardHost(BaseModel):
    id: uuid.UUID
    name: str
    status: str
    carp_status: str | None
    cluster_name: str | None
    # From the last resource sample (no live call); None when there is no sample from the last 3 minutes.
    gateways: list[GatewayHealth] | None = None
    # Readings the newest fresh sample could not take because the API key lacks the right (gateways, services, ...);
    # None = no fresh sample (or one from before this existed), [] = nothing missing.
    api_rights_missing: list[str] | None = None


class PendingAction(BaseModel):
    kind: str
    status: str
    entity_name: str
    host_name: str
    message: str | None
    created_at: datetime
    link: str


class ActivityItem(BaseModel):
    id: uuid.UUID
    created_at: datetime
    actor: str
    kind: str
    action: str
    status: str
    entity_name: str | None
    host_name: str | None
    message: str | None
    # True when OPNexus itself finished the step without a person (a CARP handover that it confirmed by observing the roles): the list says "completed automatically"
    # instead of "completed manually" (live test I, F-I5). Taken from the details of an "acknowledged" entry; False for everything else.
    automatic: bool = False


class DashboardSummary(BaseModel):
    hosts: list[DashboardHost]
    pending_actions: list[PendingAction]
    recent_activity: list[ActivityItem]
