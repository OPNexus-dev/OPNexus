from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class ApprovalSettingsRead(BaseModel):
    mode: str
    applies_to: str
    allow_self_approval: bool
    expiry_hours: int
    host_ids: list[str] = Field(default_factory=list)           # the firewalls that were picked
    effective_host_ids: list[str] = Field(default_factory=list)  # the picked ones and their cluster partners
    areas: list[str] = Field(default_factory=list)              # Q-1: the kinds of change that are under the duty (catalogue order); the rest is exempt
    available_areas: list[str] = Field(default_factory=list)    # Q-1: the kinds that have at least one route in this release (what the page offers)
    approver_accounts: int                                       # accounts that may decide (self-approval only works while this is 1)
    version: str                                                 # send back as expected_version (R23)
    updated_at: Optional[datetime] = None
    updated_by: str = ""


class ApprovalSettingsUpdate(BaseModel):
    mode: Optional[str] = None
    applies_to: Optional[str] = None
    allow_self_approval: Optional[bool] = None
    expiry_hours: Optional[int] = None
    host_ids: Optional[list[str]] = Field(default=None, max_length=1000)
    areas: Optional[list[str]] = Field(default=None, max_length=20)      # Q-1: the kinds of change UNDER the duty (None = unchanged)
    expected_version: Optional[str] = Field(default=None, max_length=64)


# ── Requests (routers/approvals.py) ──────────────────────────────────────────────────────────────────────────────────────

class ApprovalCall(BaseModel):
    """The call somebody wants to make, as the register knows it (services/approval_registry.py): method and exact path, the allowed
    query and body fields. Anything else in it is dropped, and a path that is not in the register is refused."""
    method: str = Field(min_length=3, max_length=8)
    path: str = Field(min_length=1, max_length=255)
    query: Optional[dict] = None
    body: Optional[dict] = None


class ApprovalCreate(BaseModel):
    call: ApprovalCall
    comment: str = Field(default="", max_length=2000)


class ApprovalDecide(BaseModel):
    """What the approver adds: a comment, and the acknowledgements the requester cannot give (the approver sees the finding)."""
    comment: str = Field(default="", max_length=2000)
    acknowledge_management_risk: bool = False
    acknowledge_network_risk: bool = False


class ApprovalReject(BaseModel):
    comment: str = Field(default="", max_length=2000)


class ApprovalItemRead(BaseModel):
    position: int
    object_kind: str
    object_id: Optional[str] = None
    action: str
    host_id: Optional[str] = None
    active: bool


class ApprovalRead(BaseModel):
    id: str
    status: str
    route_key: str
    call_method: str
    call_path: str
    host_ids: list[str] = Field(default_factory=list)
    summary: dict = Field(default_factory=dict)
    comment: str = ""
    requested_by_id: Optional[str] = None
    requested_by_name: str = ""
    requested_via_token: bool = False
    requested_at: datetime
    expires_at: datetime
    decided_by_name: Optional[str] = None
    decided_at: Optional[datetime] = None
    decision_comment: Optional[str] = None
    self_approved: bool = False
    close_reason: Optional[str] = None
    result: dict = Field(default_factory=dict)
    items: list[ApprovalItemRead] = Field(default_factory=list)


class ApprovalDetail(ApprovalRead):
    call_query: dict = Field(default_factory=dict)
    call_body: Optional[dict] = None
    preview: dict = Field(default_factory=dict)              # the redacted picture taken when it was requested
    live_preview: Optional[dict] = None                      # what a roll-out would be now (None: not computed, see live_error)
    live_error: Optional[dict] = None                        # {code, params} when the live state could not be read
    stale: bool = False
    can_decide: bool = False
    cannot_decide: Optional[str] = None                      # why not: own_request, permission, not_open, expired, stale, requester_invalid
    missing_permission: Optional[str] = None
    can_withdraw: bool = False
    object_gone: bool = False                                # the object of the request was deleted since (the page offers no link to it)
    hierarchy_order: dict = Field(default_factory=dict)      # desired order of the hierarchy rules on the affected firewalls (database only)


class ApprovalDecision(BaseModel):
    request: ApprovalRead
    result: dict


class ApprovalSummary(BaseModel):
    enabled: bool
    mode: str
    applies_to: str
    exempt: bool                                              # the caller rolls out directly (applies to "non approvers" and holds the right)
    host_ids: list[str] = Field(default_factory=list)       # with mode "selected": the picked firewalls and their cluster partners
    areas: list[str] = Field(default_factory=list)          # Q-1: the kinds of change under the duty (empty while the duty is off); the buttons read it
    open: int
    waiting_for_me: int
    mine_open: int
