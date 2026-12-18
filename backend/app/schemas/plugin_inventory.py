"""Schemas of the plugin inventory and the IDS status (1.46, package P2). Read only.

Nothing here carries server prose: a state is a code ("ok", "forbidden", ...) and the page words it in the language of the account.
"""
from datetime import datetime
from typing import Literal

from pydantic import BaseModel

# ok          the firewall answered and the answer was usable
# forbidden   the firewall answered 403: the API user lacks the privilege (named in `privilege`), shown as "right missing", never swallowed
# unavailable unreachable, an unknown endpoint (404), a server error or an answer that could not be used
ReadStatus = Literal["ok", "forbidden", "unavailable"]
# Why a firewall with status "unavailable" could not be read (a code, the page words it): the firewall did not answer in time (it was reached; for the
# plugin list it has to ask the package mirror first), it could not be reached at all, it answered with an error or without a usable answer.
ReadReason = Literal["timeout", "connect", "http", "unusable"]

# Why a plugin row is flagged (any of them): the first three compare the nodes of one HA pair (same cluster name), `fleet_version` the whole fleet.
PluginFlag = Literal["pair_missing", "pair_version", "pair_locked", "fleet_version", "configured_missing"]
# installed          the package is installed
# configured_missing the firewall's configuration lists the plugin but it is not installed (as `core/firmware/info` reports it)
# absent             readable firewall without this plugin
# unknown            the firewall could not be read, no verdict
CellState = Literal["installed", "configured_missing", "absent", "unknown"]


class PluginCell(BaseModel):
    state: CellState
    version: str = ""
    locked: bool = False


class PluginRow(BaseModel):
    name: str
    comment: str = ""
    cells: dict[str, PluginCell]          # host id -> cell
    flags: list[PluginFlag] = []


class PluginHost(BaseModel):
    host_id: str
    host_name: str
    cluster_name: str | None = None
    status: ReadStatus
    privilege: str | None = None          # the OPNsense privilege that is missing (status "forbidden")
    reason: ReadReason | None = None      # why the firewall could not be read (status "unavailable")
    fetched_at: datetime | None = None
    installed: int = 0                    # number of installed plugins


class PairFindingHost(BaseModel):
    host_id: str
    host_name: str
    state: CellState
    version: str = ""
    locked: bool = False


# missing      installed on some nodes of the pair, absent on others
# version      installed on all (readable) nodes, with different versions
# locked       installed on all (readable) nodes, locked on some only
# unreadable   a node of the pair could not be read, so the pair cannot be compared completely (plugin is "")
PairKind = Literal["missing", "version", "locked", "unreadable"]


class PairFinding(BaseModel):
    cluster_name: str
    kind: PairKind
    plugin: str = ""
    hosts: list[PairFindingHost]


class PluginFleet(BaseModel):
    hosts: list[PluginHost]
    plugins: list[PluginRow]
    findings: list[PairFinding]
    privilege: str                        # the privilege this page needs on the firewall (for the hint)


# ── IDS (Suricata) ──────────────────────────────────────────────────────────────────────────────────────────────

# ok the part was read, forbidden/unavailable as above, skipped = deliberately not asked (for instance the rule count while IDS is off)
SectionState = Literal["ok", "forbidden", "unavailable", "skipped"]
IdsService = Literal["running", "stopped", "disabled", "unknown"]
IdsMode = Literal["ids", "ips", "unknown"]


class IdsRuleset(BaseModel):
    name: str
    filename: str
    enabled: bool
    updated: str | None = None            # "YYYY-MM-DD HH:MM" in the firewall's own time, None = never downloaded


class IdsState(BaseModel):
    host_id: str
    host_name: str
    cluster_name: str | None = None
    status: ReadStatus
    privilege: str | None = None
    fetched_at: datetime | None = None
    sections: dict[str, SectionState] = {}                    # service, settings, rulesets, policies, rules
    partial: bool = False                                     # status "ok", but a part did not answer ("unavailable"): the values of that part are missing, not zero
    reasons: dict[str, ReadReason] = {}                       # why a part with state "unavailable" is missing (timeout: the firewall was busy, e.g. rebuilding its rule cache)
    service: IdsService | None = None                         # what the daemon does now
    enabled: bool | None = None                               # switched on in the configuration
    mode: IdsMode | None = None                               # ids = pcap live mode, ips = netmap or divert
    mode_name: str = ""                                       # pcap | netmap | divert
    interfaces: list[str] = []
    promiscuous: bool | None = None
    pattern_matcher: str = ""
    detect_profile: str = ""
    update_scheduled: bool | None = None                      # the cron job of the rule update is linked AND switched on (None: not known, e.g. no right to read the cron list)
    rulesets: list[IdsRuleset] = []
    rulesets_total: int | None = None
    rulesets_enabled: int | None = None
    rulesets_not_downloaded: int | None = None                # enabled rule sets that were never downloaded
    rules_updated: str | None = None                          # newest download among the enabled rule sets
    rules_age_days: int | None = None
    rules_enabled: int | None = None                          # number of enabled rules (a search that returns one row)
    policies_total: int | None = None
    policies_enabled: int | None = None
    policies_drop: int | None = None                          # enabled policies that turn rules into "drop"


# not_comparable      a node could not be read (host_id names it)
# enabled_differs     IDS on for one node of the pair, off for another
# mode_differs        both on, IDS on one and IPS on the other
# rulesets_differ     both on, different enabled rule sets
# rules_stale         IDS on, newest rule download older than IDS_STALE_DAYS
# rules_missing       IDS on, no enabled rule set or an enabled one never downloaded
# not_running         IDS switched on but the service does not run
IdsFindingKind = Literal["not_comparable", "enabled_differs", "mode_differs", "rulesets_differ", "rules_stale", "rules_missing", "not_running"]


class IdsFinding(BaseModel):
    kind: IdsFindingKind
    cluster_name: str | None = None
    host_ids: list[str]
    host_names: list[str]


class IdsFleet(BaseModel):
    hosts: list[IdsState]
    findings: list[IdsFinding]
    privilege: str
    stale_days: int
