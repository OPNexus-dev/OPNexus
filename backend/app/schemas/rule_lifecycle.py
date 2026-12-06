"""API shapes of the rule lifecycle (R22): owner, ticket, review date, expiry. The rule's own schemas (RuleCreate, RuleEdit,
RuleDoc) do not know any of these fields on purpose: the lifecycle is only ever written through its own routes."""
import uuid
from datetime import date, datetime, timedelta, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

# How far ahead a date may lie: a typo (year 2206) is not a plan.
MAX_YEARS_AHEAD = 10
MAX_DAYS_AHEAD = MAX_YEARS_AHEAD * 366
MIN_EXPIRY_LEAD = timedelta(minutes=5)       # an expiry has to lie at least this far in the future when it is set

ExpiryState = Literal["none", "scheduled", "running", "verifying", "done", "skipped", "failed", "missed"]


def _clean_text(value: str | None) -> str | None:
    """Free text of a person: trimmed, empty = not set, no control characters (a line break or a NUL byte has no place in a cell
    of the list, the report or the audit trail; Postgres cannot store NUL at all)."""
    if value is None:
        return None
    value = value.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("no control characters allowed")
    return value or None


class RuleLifecycleRead(BaseModel):
    """What is known about one rule. A rule without lifecycle data reads as all empty with ``updated_at`` None."""
    model_config = ConfigDict(from_attributes=True)

    rule_id: uuid.UUID
    owner: str | None = None
    ticket: str | None = None
    review_on: date | None = None
    reviewed_at: datetime | None = None
    reviewed_by: str | None = None
    expires_at: datetime | None = None
    auto_disable: bool = False
    expiry_state: ExpiryState = "none"
    expiry_next_try: datetime | None = None
    expiry_detail: dict | None = None
    updated_at: datetime | None = None     # the version mark: send it back as expected_updated_at
    updated_by: str | None = None


class LifecycleUpdate(BaseModel):
    """Owner, ticket and review date (``policy.write``). ``expected_updated_at`` is the ``updated_at`` that was read: None
    means "there was nothing yet"; a row that exists in the meantime is a conflict."""
    owner: str | None = Field(default=None, max_length=150)
    ticket: str | None = Field(default=None, max_length=100)
    review_on: date | None = None
    expected_updated_at: datetime | None = None

    @field_validator("owner", "ticket")
    @classmethod
    def _text(cls, value):
        return _clean_text(value)

    @field_validator("review_on")
    @classmethod
    def _review_range(cls, value):
        if value is not None and value > datetime.now(timezone.utc).date() + timedelta(days=MAX_DAYS_AHEAD):
            raise ValueError(f"more than {MAX_YEARS_AHEAD} years ahead")
        return value


class ExpiryUpdate(BaseModel):
    """Set, move or remove the expiry (``policy.deploy``): ``expires_at`` None removes it. ``auto_disable`` needs a date."""
    expires_at: datetime | None = None
    auto_disable: bool = False
    expected_updated_at: datetime | None = None

    @field_validator("expires_at")
    @classmethod
    def _aware(cls, value):
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("expires_at needs a time zone offset (ISO 8601, e.g. 2027-01-31T18:00:00+01:00)")
        value = value.astimezone(timezone.utc)
        if value > datetime.now(timezone.utc) + timedelta(days=MAX_DAYS_AHEAD):
            raise ValueError(f"more than {MAX_YEARS_AHEAD} years ahead")
        return value

    @model_validator(mode="after")
    def _date_for_automatic(self):
        if self.auto_disable and self.expires_at is None:
            raise ValueError("auto_disable needs expires_at")
        return self


class VersionedRequest(BaseModel):
    """Body of a route that only needs the version mark."""
    expected_updated_at: datetime | None = None


class RecertifyRequest(BaseModel):
    """"Looked at, still needed": ``review_on`` defaults to today plus the interval of the settings. The version mark is optional here:
    a recertification does not overwrite anything somebody typed."""
    review_on: date | None = None
    comment: str | None = Field(default=None, max_length=500)
    expected_updated_at: datetime | None = None

    @field_validator("comment")
    @classmethod
    def _comment(cls, value):
        if value is None:
            return None
        value = value.strip().replace("\x00", "")
        return value or None

    @field_validator("review_on")
    @classmethod
    def _review_range(cls, value):
        if value is not None and value > datetime.now(timezone.utc).date() + timedelta(days=MAX_DAYS_AHEAD):
            raise ValueError(f"more than {MAX_YEARS_AHEAD} years ahead")
        return value


ReportFilter = Literal["all", "review_due", "review_overdue", "expiring", "expired", "problem", "no_owner"]
ReviewState = Literal["none", "ok", "due", "overdue"]


class LifecycleReportItem(BaseModel):
    rule_id: uuid.UUID
    description: str
    interface: str
    action: str
    enabled: bool
    targets: list[str] = Field(default_factory=list)
    owner: str | None = None
    ticket: str | None = None
    review_on: date | None = None
    reviewed_at: datetime | None = None
    reviewed_by: str | None = None
    expires_at: datetime | None = None
    auto_disable: bool = False
    expiry_state: ExpiryState = "none"
    reason: str | None = None             # the code of the last expiry result (skipped, failed, ...), never prose
    review_state: ReviewState = "none"    # none: no review date; ok; due: within the warning days; overdue: the date has passed
    expiring: bool = False                # the expiry lies ahead, within the warning days
    expired: bool = False                 # the expiry has passed
    updated_at: datetime | None = None


class LifecycleReport(BaseModel):
    filter: ReportFilter
    generated_at: datetime
    total: int
    counts: dict[str, int]                # rules per filter, for the chips of the list
    items: list[LifecycleReportItem]
