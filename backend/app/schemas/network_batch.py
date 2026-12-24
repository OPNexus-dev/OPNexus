"""Batch change of DNS/DHCP objects of ONE firewall (1.44 Phase 2, P2-06; design: docs/PLAN-1.44-PHASE2-DNS-DHCP.md P5 and the design review).

The request carries up to 100 changes in an order that matters (a later row may refer to an object an earlier row adds). The checks that give a
structured answer (how many rows, which kinds, the references between rows) are made by ``network_batch_service.validate_request`` and answer
``422 NETWORK_BATCH_INVALID`` with the row and the reason; this schema only bounds what is parsed at all.
"""
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from app.services.text_clean import has_hidden

BATCH_MAX_ITEMS = 100
BATCH_PARSE_LIMIT = 1000        # the schema parses at most this many rows; 101..1000 get the structured answer `too_many`
BATCH_BODY_LIMIT = 150_000      # characters of the serialised body (less than the 200_000 an approval request may store, with room for its own fields)


class NetworkBatchItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: str = Field(max_length=40)
    action: Literal["add", "set", "del"]
    # Goes into a URL path and into the audit log (String(36)): the firewall's own ids are UUIDs, nothing else is accepted.
    uuid: str | None = Field(default=None, pattern=r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
    fields: dict[str, Any] = Field(default_factory=dict)

    @field_validator("fields")
    @classmethod
    def _few_fields(cls, value: dict) -> dict:
        if len(value) > 40:
            raise ValueError("at most 40 fields per row")
        return value


class NetworkBatchRequest(BaseModel):
    items: list[NetworkBatchItem] = Field(max_length=BATCH_PARSE_LIMIT)
    # Metadata only: where the batch comes from and a name for the history. Neither decides anything, neither is part of the token.
    source: Literal["csv", "migration", "undo", "api"] = "api"
    label: str = Field(default="", max_length=120)
    # P2-20, source "migration" only: the time (epoch seconds) the server made the plan at (`planned_at` of the migration answer). The plan is made from the ISC
    # configuration as read then: a batch of this source older than `isc_migration.ISC_MAX_AGE_S` is refused by `validate_request` at preview AND at execute, so an
    # approval that is used hours later is refused too (plan again). Decides nothing else and is not part of the token. Ignored for the other sources.
    planned_at: int | None = Field(default=None, ge=0, le=4_102_444_800)
    # 1.45 K2: save the rows but do not apply them (no `reconfigure`): the rows are written and read back, the batch ends as `saved`, and the apply is a call of its own
    # (`POST .../network/batches/{batch_id}/apply`). Only for a batch that holds Kea rows only (`validate_request`: `defer_kea_only`). The HA assistant needs it to put
    # the copy of the configuration to the partner BETWEEN saving and applying (LIVE-K0: about 21 s without DHCP instead of 66 s).
    defer_apply: bool = False

    @field_validator("label")
    @classmethod
    def _plain_label(cls, value: str) -> str:
        if has_hidden(value):
            raise ValueError("no control or invisible characters")
        return value.strip()


class NetworkBatchExecute(NetworkBatchRequest):
    preview_token: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
    acknowledge: bool = False
    # Q7-03 as for a single change: given, it must equal the risk codes of the batch as the firewall shows them at execute (NETWORK_ACK_STALE).
    acknowledged_risks: list[Annotated[str, StringConstraints(pattern=r"^[a-z0-9_]{1,64}$")]] | None = Field(default=None, max_length=64)
    comment: str | None = Field(default=None, max_length=500)
    # P2-21: the history entry this batch takes back (checked at execute, written to the audit rows of the batch).
    undo_of: str | None = Field(default=None, pattern=r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

    @field_validator("comment")
    @classmethod
    def _plain_comment(cls, value: str | None) -> str | None:
        if has_hidden(value, allow="\n"):
            raise ValueError("no control or invisible characters")
        return value


class NetworkBatchGroup(BaseModel):
    """One code of risks/warnings/blocks with the rows it applies to (the parameters are those of the first row)."""
    code: str
    params: dict[str, Any] = Field(default_factory=dict)
    rows: list[int]


class NetworkBatchError(BaseModel):
    code: str
    params: dict[str, Any] = Field(default_factory=dict)


class NetworkBatchRef(BaseModel):
    field: str
    index: int


class NetworkBatchRow(BaseModel):
    index: int
    kind: str
    action: str
    uuid: str | None
    verdict: Literal["new", "change", "same", "error"]
    changes: list[dict[str, Any]] = []
    labels: dict[str, dict[str, str]] = Field(default_factory=dict)
    risks: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    blocks: list[dict[str, Any]] = []
    error: NetworkBatchError | None = None
    ref: NetworkBatchRef | None = None
    refs: list[NetworkBatchRef] = []        # every reference of the row (P2-20: a Kea subnet lists several own options); `ref` is the first
    lossy_fields: list[str] = []


class NetworkBatchPreview(BaseModel):
    token: str | None
    can_execute: bool
    requires_acknowledgement: bool
    host_id: str
    host_name: str
    management_device: str | None
    rows: list[NetworkBatchRow]
    risks: list[NetworkBatchGroup]
    warnings: list[NetworkBatchGroup]
    blocks: list[NetworkBatchGroup]
    services: list[str]
    ha: dict[str, dict[str, Any]] = Field(default_factory=dict)
    counts: dict[str, int]
    revisions_max: int
    budget_s: int
    deferred: bool = False        # the batch was asked to save without applying (`defer_apply`)


class NetworkBatchResult(BaseModel):
    status: Literal["applied", "unverified", "saved"]
    batch_id: str
    backup_id: str
    event_id: str | None = None                                 # RV30: the history entry (the end entry of the batch): what the result dialog passes as `undo_of`
    created: dict[str, str] = Field(default_factory=dict)       # row index -> uuid of the object the row added
    rows: list[dict[str, Any]] = []                             # per written row: index, kind, action, uuid, verified, mismatches
    apply: dict[str, str] = Field(default_factory=dict)         # service -> ok (deferred: "deferred", the apply is still to come)
    verified: bool
    unverified_rows: list[int] = []
    duration_ms: int
    ha_sync: list[dict] | None = None                           # 1.46: the sync items whose partner does not have this batch yet ([{item, receivers}])


class NetworkBatchApplied(BaseModel):
    """The answer of the apply of a saved batch (1.45 K2)."""
    status: Literal["applied", "unverified"]
    batch_id: str
    apply: dict[str, str] = Field(default_factory=dict)         # service -> ok | failed | not_running | unknown
    duration_ms: int
