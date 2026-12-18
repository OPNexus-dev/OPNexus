"""Schemas of the DNS (Unbound) strand, 1.44 (R30). WP-00: module head only; the models arrive with WP-12a ff.

New DNS/DHCP schemas go here and in schemas/dhcp.py, not into schemas/network.py (plan 1.44, section 3.1).
"""

# ── DNS inventory (WP-12a) ────────────────────────────────────────────────────────────────────────────────────────
# What OPNexus keeps of the Unbound model of a firewall (services/dns_inventory.py, table network_inventory, area "dns"). Every field here
# is on a whitelist: a field that is not listed is never read into the cache. Blocklists carry COUNTS, never their URLs or domains.
from datetime import datetime
from typing import Literal, Optional
from uuid import UUID

from pydantic import BaseModel, Field


class DnsHostAlias(BaseModel):
    uuid: str
    enabled: bool = True
    hostname: str = ""
    domain: str = ""
    description: str = ""


class DnsOverride(BaseModel):
    uuid: str
    enabled: bool = True
    hostname: str = ""
    domain: str = ""
    rr: str = "A"                       # A, AAAA, MX, TXT
    server: str = ""
    mx: str = ""
    mxprio: Optional[int] = None
    ttl: Optional[int] = None
    txtdata: str = ""
    addptr: bool = False
    description: str = ""
    aliases: list[DnsHostAlias] = Field(default_factory=list)


class DnsForward(BaseModel):
    uuid: str
    kind: Literal["forward", "dot"] = "forward"
    enabled: bool = True
    domain: str = ""
    server: str = ""
    port: Optional[int] = None
    verify: str = ""                    # DNS over TLS: name in the certificate of the server
    forward_tcp_upstream: bool = False
    forward_first: bool = False
    description: str = ""


class DnsAcl(BaseModel):
    uuid: str
    enabled: bool = True
    name: str = ""
    action: str = ""
    networks: list[str] = Field(default_factory=list)
    description: str = ""


class DnsBlocklist(BaseModel):
    """Display only (J5): counts instead of the lists themselves (URLs can carry tokens, domain lists can be huge)."""
    uuid: str
    enabled: bool = True
    description: str = ""
    types: list[str] = Field(default_factory=list)      # ids of the predefined lists that are selected
    custom_lists: int = 0                               # number of own list URLs
    allowlist_count: int = 0
    blocklist_count: int = 0
    wildcard_count: int = 0
    source_nets: list[str] = Field(default_factory=list)


class DnsSettings(BaseModel):
    enabled: bool = False
    port: Optional[int] = None
    active_interfaces: list[str] = Field(default_factory=list)   # empty = all interfaces
    dnssec: bool = False
    dns64: bool = False
    regdhcp: bool = False
    regdhcpstatic: bool = False
    regdhcpdomain: str = ""
    hideidentity: bool = False
    hideversion: bool = False
    prefetch: bool = False
    rebind_protection: bool = False                              # the list of private addresses is not empty
    privateaddress_count: int = 0
    acl_default_action: str = ""                                 # allow, deny, refuse
    forwarding_system_nameservers: bool = False
    query_logging: bool = False
    # 1.46 S3-1 (read only): the interfaces Unbound sends its own queries from (`general.outgoing_interface`). None = not read yet (an older cached copy).
    outgoing_interfaces: Optional[list[str]] = None


class DnsmasqDns(BaseModel):
    enabled: bool = False
    port: Optional[int] = None
    regdhcp: bool = False
    regdhcpstatic: bool = False
    # 1.46 S3-1 (read only): the interfaces dnsmasq listens on (`interface`, empty = all) and those without DHCP, RA and TFTP (`dhcp.no_interface`).
    # None = not read yet (an older cached copy). `dns_port` of OPNsense is not kept: it is computed from `port` (empty = 53) and no switch.
    interfaces: Optional[list[str]] = None
    no_dhcp_interfaces: Optional[list[str]] = None


# source: "settings" (one `settings/get`), "search_fallback" (single searches: the API user may not read settings/get, or its answer
# was too big); a section that the firewall did not deliver is named in `unavailable`.
DnsSource = Literal["settings", "search_fallback"]
DNS_SECTIONS = ("overrides", "forwards", "acls", "blocklists", "settings", "dnsmasq")


class HostDnsData(BaseModel):
    source: DnsSource = "settings"
    overrides: list[DnsOverride] = Field(default_factory=list)
    forwards: list[DnsForward] = Field(default_factory=list)    # type forward and DNS over TLS (kind)
    acls: list[DnsAcl] = Field(default_factory=list)
    blocklists: list[DnsBlocklist] = Field(default_factory=list)
    settings: Optional[DnsSettings] = None
    dnsmasq: Optional[DnsmasqDns] = None
    unavailable: list[str] = Field(default_factory=list)
    truncated: list[str] = Field(default_factory=list)          # sections that hold more rows than OPNexus keeps (P2-01, Q7-06): the rest is not shown


class HostDns(HostDnsData):
    host_id: UUID
    host_name: str
    fetched_at: Optional[datetime] = None   # when the data was read; None = never (see error)
    error: Optional[str] = None             # unreachable | forbidden | invalid_answer | too_large: the last attempt failed, the data (if any) is older


class DnsFleetCounts(BaseModel):
    overrides: int = 0
    aliases: int = 0
    forwards: int = 0
    dot: int = 0
    acls: int = 0
    blocklists: int = 0


class DnsFleetRow(BaseModel):
    host_id: UUID
    host_name: str
    cluster_name: Optional[str] = None
    fetched_at: Optional[datetime] = None
    counts: DnsFleetCounts = Field(default_factory=DnsFleetCounts)
    unbound_enabled: Optional[bool] = None      # None = the settings were not delivered
    acl_default_action: Optional[str] = None
    error: Optional[str] = None


class DnsRecordRow(BaseModel):
    host_id: UUID
    host_name: str
    override: DnsOverride


# ── DNS diagnostics (WP-17) ───────────────────────────────────────────────────────────────────────────────────────
# Reading and testing only. `resolve` asks several firewalls to look one name up (a lookup runs on the firewall, the answer is shown and never
# stored); `stats` carries three sums of Unbound and nothing else; the blocklist test says whether a name would be blocked.
MAX_RESOLVE_HOSTS = 20


class DnsResolveRequest(BaseModel):
    name: str = Field(min_length=1, max_length=253)
    host_ids: list[UUID] = Field(min_length=1, max_length=MAX_RESOLVE_HOSTS)
    server: Optional[str] = Field(default=None, max_length=64)   # an upstream of the forwards the firewall holds ("test a forward"); empty = its own resolver


class DnsResolveRecord(BaseModel):
    answers: list[str] = Field(default_factory=list)
    query_time: str = ""
    server: str = ""


# disabled: the firewall is switched off in OPNexus, no call was made; server_not_forward: `server` is no plain forward of this firewall, no call
# was made; rejected: the firewall refused the input; unreachable: no answer; query_failed: the firewall ran the query and reports an error
# (`message`, e.g. the server asked did not answer).
DnsResolveError = Literal["disabled", "server_not_forward", "rejected", "unreachable", "query_failed"]


class DnsResolveRow(BaseModel):
    host_id: UUID
    host_name: str
    ok: bool = False
    records: dict[str, DnsResolveRecord] = Field(default_factory=dict)
    error: Optional[DnsResolveError] = None
    message: str = ""


class DnsResolveResponse(BaseModel):
    name: str
    server: str = ""
    results: list[DnsResolveRow] = Field(default_factory=list)


class DnsStats(BaseModel):
    """Sums of the Unbound counters (`total.num` of `diagnostics/stats`). Never per thread, never client data."""
    host_id: UUID
    available: bool = False
    reason: Optional[Literal["forbidden", "unreachable", "not_running", "invalid_answer"]] = None
    queries: Optional[int] = None
    cache_hits: Optional[int] = None
    cache_misses: Optional[int] = None
    hit_ratio: Optional[float] = None       # cache_hits / queries, 0..1; None without queries


class DnsBlocklistTestRequest(BaseModel):
    domain: str = Field(min_length=1, max_length=253)


class DnsBlocklistTest(BaseModel):
    domain: str
    blocked: bool


# ── DNS consistency report (WP-19) ───────────────────────────────────────────────────────────────────────────────
# Hints over the cached inventories of all firewalls (services/dns_consistency.py). Never a block, never a write (plan E13): a hint can be intended
# (split horizon), so the report only says what it sees.
DnsFindingCode = Literal[
    "name_different_targets",       # the same name answers different things on firewalls that are not partners
    "duplicate",                    # the same name, type and target twice on one firewall
    "ambiguous_ptr",                # two names with PTR for one address on one firewall
    "override_under_forward",       # an override sits under a domain the firewall forwards
    "forward_to_dnsmasq_dns_off",   # a forward to the local dnsmasq port while dnsmasq does not answer DNS
    "override_hits_central_alias",  # an override resolves a name a central host alias holds
]


class DnsFindingEntry(BaseModel):
    host_id: UUID
    value: str = ""


class DnsFinding(BaseModel):
    code: DnsFindingCode
    name: str                       # what the hint is about: a name, an address, a domain
    rr: str = ""                    # record type where it matters (name_different_targets, duplicate)
    entries: list[DnsFindingEntry] = Field(default_factory=list)   # which firewall says what


class DnsConsistencyHost(BaseModel):
    host_id: UUID
    host_name: str


class DnsConsistency(BaseModel):
    findings: list[DnsFinding] = Field(default_factory=list)
    checked: list[DnsConsistencyHost] = Field(default_factory=list)      # firewalls whose cached inventory went into the report
    unchecked: list[DnsConsistencyHost] = Field(default_factory=list)    # enabled firewalls without a readable inventory (never read yet)
    # Rules that were not evaluated for this caller: `override_hits_central_alias` without the right `policy.read` (it would name central aliases).
    # Not an error and not "no finding": the page says that the rule was not checked.
    rules_not_checked: list[str] = Field(default_factory=list)


# ── P2-12: DNS diagnosis E8 ─────────────────────────────────────────────────────────────────────────────────────────
class DnsLiveCheck(BaseModel):
    """After a host override was applied: what the firewall's own Unbound answers for the name. Extra information, never part of `verified`."""
    name: str
    record_type: str
    expected: str
    answered: list[str] = Field(default_factory=list)
    match: Optional[bool] = None            # True: it answers the new address; False: something else or nothing; None: not checked (the lookup failed)
    # P2-18: "blocklist" = the blocklist test instead of a lookup: `name` is a domain the policy must block, `expected` "Block", `answered` what the test said
    check: Literal["lookup", "blocklist"] = "lookup"


class DnsUpstream(BaseModel):
    address: str
    kind: Literal["forward", "dot"]
    domain: str = ""
    known: bool = False                     # False: the address is not in the infra cache of Unbound (it has not answered so far)
    state: Literal["ok", "lame", "timeout", "unknown"] = "unknown"      # timeout: Unbound's queries to it went unanswered and it backs off (LE-1)
    timeouts: int = 0                       # the queries that timed out (A, AAAA, other) while state is "timeout"
    rtt_ms: Optional[int] = None
    ttl_s: Optional[int] = None


class DnsUpstreams(BaseModel):
    host_id: UUID
    status: Literal["ok", "none", "unavailable"]      # none: no forward or DoT server is configured; unavailable: the firewall did not deliver the infra cache
    rows: list[DnsUpstream] = Field(default_factory=list)


class DnsLocalRow(BaseModel):
    name: str
    ttl: str = ""
    rrtype: str = ""
    value: str = ""


class DnsLocalData(BaseModel):
    rows: list[DnsLocalRow] = Field(default_factory=list)
    total: int = 0                          # matches before the cut
    truncated: bool = False
