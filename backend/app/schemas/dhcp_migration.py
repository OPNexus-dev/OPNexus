"""The report of the move from ISC to Kea or dnsmasq, stage 1 (1.44 Phase 2, P2-13). Read only: nothing here is written to a firewall.

Built by `services/isc_migration.plan` (a pure function). Every element of the ISC configuration is one `MigrationItem` with a verdict:
  direct      moves one to one
  adapted     moves, but the shape changes (an own option, an inverted switch, a merged pool): `reason` says what
  manual      has no counterpart in the target or cannot be moved safely: a person decides (`reason` says why)
  conflict    the target already holds an object for it: stage 2 never overwrites and never skips silently
  not_needed  ISC-only (OMAPI, a switched-off interface): nothing to do
The `targets` of an item are proposals for stage 2 (P2-20): objects in the field names of the network change flow. Targets with the same `ref` are
parts of one object and are merged (`isc_migration.merge_targets`).

Personal data: the items of static assignments (`staticmap`, `staticmap_option`) carry a `subject` (MAC address, address, name) and targets with them.
`isc_migration.redact` removes them for a caller without `hosts.leases`; the numbers (`counts`, `staticmaps`, `categories`, `reasons`) stay.
The `targets` hold option VALUES (boot file, TFTP server, root path, free-text options: a URL can carry credentials): `isc_migration.strip_values` removes them
for a caller without `hosts.prepare` (the right to prepare the changes that would write them).
"""
from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field, StringConstraints

Verdict = Literal["direct", "adapted", "manual", "conflict", "not_needed"]
VERDICTS: tuple[str, ...] = ("direct", "adapted", "manual", "conflict", "not_needed")
Target = Literal["kea", "dnsmasq"]
# The categories whose items belong to a person's device: dropped by `redact`.
PERSONAL_CATEGORIES = ("staticmap", "staticmap_option")


class MigrationTarget(BaseModel):
    """A proposed object of the target service, or a part of one. `fields` use the names of the network change flow (`kea_subnet`, `kea_reservation`,
    `kea_option`, `dhcp_range`, `dhcp_host`, `dhcp_option`, `dhcp_boot`); `refs` name other targets (`field -> [ref]`; `existing:<uuid>` = an object that
    is already on the firewall)."""
    ref: str
    kind: str
    fields: dict[str, str] = Field(default_factory=dict)
    refs: dict[str, list[str]] = Field(default_factory=dict)


class MigrationSubject(BaseModel):
    """What identifies a static assignment: personal data. Present only on the items of a caller with `hosts.leases`."""
    mac: str = ""
    client_id: str = ""
    address: str = ""
    hostname: str = ""


class MigrationItem(BaseModel):
    id: str
    interface: str                      # the ISC interface key (lan, opt1, ...); "" for an item of the whole configuration
    category: str                       # network, range, pool, lease_time, option, boot, behaviour, failover, ddns, omapi, staticmap, staticmap_option, interface
    source: str                         # the ISC key or element the item comes from
    verdict: Verdict
    reason: str = ""                    # a code (translated in the UI); "" = nothing to say
    hints: list[str] = Field(default_factory=list)      # more codes (in_pool, autocollect_off, ...)
    params: dict[str, str | int | bool | list[str]] = Field(default_factory=dict)   # numbers, codes, ids: no MAC address, name or secret
    targets: list[MigrationTarget] = Field(default_factory=list)
    depends_on: list[str] = Field(default_factory=list)  # ids of items whose objects this one needs (the subnet)
    subject: MigrationSubject | None = None


class MigrationStaticStats(BaseModel):
    total: int = 0
    in_pool: int = 0
    without_ip: int = 0
    with_own_options: int = 0
    with_client_id: int = 0
    mac_on_other_interface: int = 0     # the same MAC address is also assigned on another interface (allowed: one reservation per subnet)


class MigrationInterface(BaseModel):
    key: str
    label: str = ""
    enabled: bool
    network: str = ""                   # CIDR of the interface's static IPv4 network; "" = none
    items: list[MigrationItem]
    counts: dict[str, int]              # verdict -> number of items
    staticmaps: MigrationStaticStats


class MigrationStats(BaseModel):
    interfaces: int = 0
    enabled_interfaces: int = 0
    interfaces_without_ipv4: int = 0
    ranges: int = 0
    pools: int = 0
    staticmaps: int = 0
    staticmaps_skipped: int = 0         # beyond the limit of the report (MAX_PLAN_STATICMAPS): not looked at, never silently
    staticmaps_in_pool: int = 0
    staticmaps_without_ip: int = 0
    staticmaps_with_own_options: int = 0
    staticmaps_with_client_id: int = 0
    macs_on_several_interfaces: int = 0
    failover_interfaces: int = 0
    ddns_interfaces: int = 0


class MigrationReport(BaseModel):
    target: Target
    interfaces: list[MigrationInterface]
    summary: dict[str, int]                             # verdict -> number of items (all interfaces)
    categories: dict[str, dict[str, int]]               # category -> verdict -> number
    reasons: dict[str, int]                             # reason code -> number of items (adapted, manual, conflict)
    stats: MigrationStats
    notes: list[str] = Field(default_factory=list)      # codes: isc_eol, dnsmasq_no_lease_sync, conflicts_not_checked, assignments_truncated, ...
    details_hidden: bool = False                        # True: the items of static assignments were left out (the caller lacks `hosts.leases`)
    values_hidden: bool = False                         # True: the proposed target objects (they hold option values) were left out (the caller lacks `hosts.prepare`)
    fingerprint: str = ""                               # of what THIS caller sees (ids, verdicts, reasons, who the assignments are): the plan route compares it (P2-20)


class MigrationAnswer(BaseModel):
    """What the route answers. `isc_status`: "none" (the ISC plugin is not installed or unknown), "ok", "throttled" (read a moment ago: ask again),
    "unavailable" (could not be read or parsed). `report` only with "ok"."""
    host_id: str
    target: Target
    isc_status: Literal["none", "ok", "throttled", "unavailable"]
    report: MigrationReport | None = None


# ── Stage 2 (P2-20): the report as a batch change ────────────────────────────────────────────────────────────────────────────────
# The route `POST .../dhcp/migration/batch?target=kea` READS (the ISC configuration, the Kea state) and answers the rows of ONE batch change of ONE interface;
# the batch routes of P2-06 check and execute it (source "migration"). The rows hold option values and, with `hosts.leases`, MAC addresses and names.
BATCH_FIELD_TEXT = Annotated[str, StringConstraints(min_length=1, max_length=200)]


class MigrationBatchRequest(BaseModel):
    """What to move: one ISC interface (`lan`, `opt1`, ...), and the ids of the report items the person ticked (`None`: everything that moves)."""
    interface: Annotated[str, StringConstraints(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.:-]+$")]
    selected: list[BATCH_FIELD_TEXT] | None = Field(default=None, max_length=5000)
    # The `fingerprint` of the report the ids were taken from (the item ids count the assignments of the file: after a change of the ISC configuration the same id
    # may name another assignment). With a `selected` list it is required: a different one is a block `report_changed`.
    report_fingerprint: str | None = Field(default=None, max_length=64)


class MigrationBlock(BaseModel):
    """A prerequisite that is not met (a code the page translates). Nothing is planned while one is open."""
    code: str
    params: dict[str, str | int | bool | list[str]] = Field(default_factory=dict)


class MigrationBatchRow(BaseModel):
    index: int
    kind: str
    item_ids: list[str]                 # the report items the object comes from


class MigrationSkipped(BaseModel):
    """An element of the interface that is not in this batch, and why (a report reason such as `kea_subnet_exists`, or `not_selected`, `dependency_missing`,
    `incomplete_object`). No subject (MAC, name, address): the page knows the item by its id."""
    id: str
    category: str
    source: str
    verdict: Verdict
    reason: str = ""


class MigrationBatchPlan(BaseModel):
    items: list[dict[str, Any]]         # the rows of the batch change: {kind, action: "add", fields}
    rows: list[MigrationBatchRow]
    counts: dict[str, int]              # kind -> rows of this batch
    remaining: int                      # reservations that are still to create after this batch (the next call plans them)
    already_present: int                # assignments the target holds already (same address, network and MAC address): nothing to do
    skipped: list[MigrationSkipped]
    skipped_total: int
    unknown_selected: int               # ticked ids the current report does not know (it changed): the page asks for a reload
    notes: list[str] = Field(default_factory=list)
    reservations_hidden: bool = False   # True: the assignments were left out (the caller lacks `hosts.leases`)


class MigrationBatchAnswer(BaseModel):
    host_id: str
    target: Target
    interface: str
    isc_status: Literal["none", "ok", "throttled", "unavailable"]
    blocks: list[MigrationBlock] = Field(default_factory=list)
    plan: MigrationBatchPlan | None = None
    valid_for_s: int = 300              # the plan is made from the ISC configuration as read now: after this many seconds the page asks again
    planned_at: int = 0                 # epoch seconds the planning STARTED: the batch carries it (`planned_at`) and the server refuses the batch when it is older than valid_for_s
