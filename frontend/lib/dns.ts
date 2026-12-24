// Types and small helpers of the DNS (Unbound) strand, 1.44 (R30).
// New DNS types go here, not into lib/api.ts (plan 1.44, section 3.1); the calls themselves sit in the `// ── DNS (1.44)` block of api.ts.
// The types mirror backend/app/schemas/dns.py (WP-12a); the helpers are pure so they can be tested without a browser.

export interface DnsHostAlias {
  uuid: string;
  enabled: boolean;
  hostname: string;
  domain: string;
  description: string;
}

export interface DnsOverride {
  uuid: string;
  enabled: boolean;
  hostname: string;
  domain: string;
  rr: string;
  server: string;
  mx: string;
  mxprio: number | null;
  ttl: number | null;
  txtdata: string;
  addptr: boolean;
  description: string;
  aliases: DnsHostAlias[];
}

export interface DnsForward {
  uuid: string;
  kind: "forward" | "dot";
  enabled: boolean;
  domain: string;
  server: string;
  port: number | null;
  verify: string;
  forward_tcp_upstream: boolean;
  forward_first: boolean;
  description: string;
}

export interface DnsAcl {
  uuid: string;
  enabled: boolean;
  name: string;
  action: string;
  networks: string[];
  description: string;
}

/** Display only: counts instead of the lists themselves (the server never sends URLs or domains of a blocklist). */
export interface DnsBlocklist {
  uuid: string;
  enabled: boolean;
  description: string;
  types: string[];
  custom_lists: number;
  allowlist_count: number;
  blocklist_count: number;
  wildcard_count: number;
  source_nets: string[];
}

export interface DnsSettings {
  enabled: boolean;
  port: number | null;
  active_interfaces: string[];
  dnssec: boolean;
  dns64: boolean;
  regdhcp: boolean;
  regdhcpstatic: boolean;
  regdhcpdomain: string;
  hideidentity: boolean;
  hideversion: boolean;
  prefetch: boolean;
  rebind_protection: boolean;
  privateaddress_count: number;
  acl_default_action: string;
  forwarding_system_nameservers: boolean;
  query_logging: boolean;
}

export interface DnsmasqDns {
  enabled: boolean;
  port: number | null;
  regdhcp: boolean;
  regdhcpstatic: boolean;
}

export type DnsSource = "settings" | "search_fallback";
export type DnsSection = "overrides" | "forwards" | "acls" | "blocklists" | "settings" | "dnsmasq";
/** Why the last read of a firewall failed (the data shown, if any, is older). */
export type DnsReadError = "unreachable" | "forbidden" | "invalid_answer" | "too_large";

export interface HostDns {
  host_id: string;
  host_name: string;
  fetched_at: string | null;
  source: DnsSource;
  overrides: DnsOverride[];
  forwards: DnsForward[];
  acls: DnsAcl[];
  blocklists: DnsBlocklist[];
  settings: DnsSettings | null;
  dnsmasq: DnsmasqDns | null;
  unavailable: string[];
  /** Sections that hold more rows than OPNexus keeps (P2-01): the rest is not shown. Older cached copies lack the field. */
  truncated?: string[];
  error: string | null;
}

export interface DnsFleetCounts {
  overrides: number;
  aliases: number;
  forwards: number;
  dot: number;
  acls: number;
  blocklists: number;
}

export interface DnsFleetRow {
  host_id: string;
  host_name: string;
  cluster_name: string | null;
  fetched_at: string | null;
  counts: DnsFleetCounts;
  unbound_enabled: boolean | null;
  acl_default_action: string | null;
  error: string | null;
}

export interface DnsRecordRow {
  host_id: string;
  host_name: string;
  override: DnsOverride;
}

/** The server never answers more than this many records (services/dns_inventory.py MAX_RECORDS). */
export const DNS_RECORD_LIMIT = 500;
/** A read or attempt younger than this answers from the cache (B4): the refresh button cannot get fresher data before. */
export const DNS_THROTTLE_SECONDS = 60;

/** Name of a record: "host.domain", or one of the two when the other is empty. Lower case, like the server compares. */
export function fqdn(hostname: string, domain: string): string {
  return [hostname, domain].filter(Boolean).join(".").toLowerCase();
}

/** The alias names of an override as full names (an alias without a domain takes the one of its override). */
export function aliasNames(override: Pick<DnsOverride, "domain" | "aliases">): string[] {
  return override.aliases.filter((a) => a.hostname).map((a) => fqdn(a.hostname, a.domain || override.domain));
}

/** Aliases of the inventory by the uuid of their override: the live list of overrides shows them as a sub line. */
export function aliasesByOverride(overrides: DnsOverride[]): Map<string, string[]> {
  const map = new Map<string, string[]>();
  for (const o of overrides) {
    const names = aliasNames(o);
    if (names.length > 0) map.set(o.uuid, names);
  }
  return map;
}

/** Same match as the server (name, alias name, address, description, text), case blind; an empty needle matches everything. */
export function matchesOverride(override: DnsOverride, query: string): boolean {
  const needle = query.trim().toLowerCase();
  if (!needle) return true;
  const haystack = [fqdn(override.hostname, override.domain), override.server, override.description, override.txtdata, ...aliasNames(override)];
  return haystack.some((text) => text && text.toLowerCase().includes(needle));
}

export function filterRecords(rows: DnsRecordRow[], query: string): DnsRecordRow[] {
  return rows.filter((r) => matchesOverride(r.override, query));
}

export type CountKey = keyof DnsFleetCounts;
const COUNT_ORDER: CountKey[] = ["overrides", "aliases", "forwards", "dot", "acls", "blocklists"];

/** The counts of a firewall that are not zero, in a fixed order: for a compact summary line. */
export function countSummary(counts: DnsFleetCounts): { key: CountKey; count: number }[] {
  return COUNT_ORDER.filter((key) => counts[key] > 0).map((key) => ({ key, count: counts[key] }));
}

/** Whole seconds since `fetchedAt` (never negative); null when it was never read or the date is unreadable. */
export function ageSeconds(fetchedAt: string | null | undefined, now: number): number | null {
  if (!fetchedAt) return null;
  const at = Date.parse(fetchedAt);
  if (Number.isNaN(at)) return null;
  return Math.max(0, Math.floor((now - at) / 1000));
}

/** RV13: a stored copy older than this is read again once in the background when the DNS pages open (the server throttles to one reading per minute anyway). */
export const AUTO_REFRESH_AFTER_SECONDS = 60;

export type AgeUnit = "justNow" | "seconds" | "minutes" | "hours" | "days";

/** Age as a unit and a number for the translation: just now (< 10 s), seconds, minutes, hours, days. */
export function ageParts(seconds: number): { unit: AgeUnit; n: number } {
  if (seconds < 10) return { unit: "justNow", n: 0 };
  if (seconds < 60) return { unit: "seconds", n: seconds };
  if (seconds < 3600) return { unit: "minutes", n: Math.floor(seconds / 60) };
  if (seconds < 86400) return { unit: "hours", n: Math.floor(seconds / 3600) };
  return { unit: "days", n: Math.floor(seconds / 86400) };
}

/** Seconds until the server reads the firewall again on request (B4), counted from the last read; 0 when it would read now. */
export function throttleRemaining(fetchedAt: string | null | undefined, now: number): number {
  const age = ageSeconds(fetchedAt, now);
  return age === null ? 0 : Math.max(0, DNS_THROTTLE_SECONDS - age);
}

/**
 * Did the refresh answer with the stored copy instead of a new reading? The server does not say so (no error, 200): the time of the
 * last reading and the error stay the same.
 */
export function isThrottledAnswer(before: HostDns | null, after: HostDns): boolean {
  return before !== null && before.fetched_at === after.fetched_at && before.error === after.error;
}

/** Was this section not delivered by the firewall (missing right or older version)? */
export function isUnavailable(dns: Pick<HostDns, "unavailable">, section: DnsSection): boolean {
  return dns.unavailable.includes(section);
}

/** Read errors the server reports, reduced to the four it knows; anything else counts as unreadable. */
export function readErrorKey(error: string | null): DnsReadError | null {
  if (!error) return null;
  return error === "forbidden" || error === "invalid_answer" || error === "too_large" ? error : "unreachable";
}

/** True when no data was ever read (first read failed): there is nothing to show, only the reason. */
export function neverRead(dns: Pick<HostDns, "fetched_at">): boolean {
  return !dns.fetched_at;
}

/** Flags of the Unbound settings in display order; the value shown is a switch (on/off). */
export const SETTING_FLAGS = [
  "enabled", "dnssec", "dns64", "regdhcp", "regdhcpstatic", "hideidentity", "hideversion", "prefetch", "rebind_protection",
  "forwarding_system_nameservers", "query_logging",
] as const satisfies readonly (keyof DnsSettings)[];

// ── Diagnostics (WP-17) ────────────────────────────────────────────────────────────────────────────────────────
// Mirrors schemas/dns.py (DnsResolve*, DnsStats, DnsBlocklistTest). Nothing here is stored: a result is shown and gone.

/** The server takes at most this many firewalls per name test (schemas/dns.py MAX_RESOLVE_HOSTS). */
export const MAX_RESOLVE_HOSTS = 20;

export interface DnsResolveRecord {
  answers: string[];
  query_time: string;
  server: string;
}

/** Why a firewall did not answer: switched off in OPNexus, `server` is no plain forward of it, it refused the input, it was unreachable, or it ran
 *  the query and reports an error (`message`: what its lookup tool said, e.g. that the server asked did not answer). */
export type DnsResolveError = "disabled" | "server_not_forward" | "rejected" | "unreachable" | "query_failed";

export interface DnsResolveRow {
  host_id: string;
  host_name: string;
  ok: boolean;
  records: Record<string, DnsResolveRecord>;
  error: DnsResolveError | null;
  message?: string;
}

export interface DnsResolveResponse {
  name: string;
  server: string;
  results: DnsResolveRow[];
}

export type DnsStatsReason = "forbidden" | "unreachable" | "not_running" | "invalid_answer";

export interface DnsStats {
  host_id: string;
  available: boolean;
  reason: DnsStatsReason | null;
  queries: number | null;
  cache_hits: number | null;
  cache_misses: number | null;
  hit_ratio: number | null;
}

export interface DnsBlocklistTest {
  domain: string;
  blocked: boolean;
}

/**
 * The data part of a record line of the firewall ("name. 300 IN A 192.0.2.10" -> "192.0.2.10"): name and TTL differ from firewall to firewall
 * without meaning anything, so they must not make two answers look different. A line that does not have this shape is kept whole
 * (unchecked: the exact shape the firewall delivers is only known from the lab).
 */
export function answerData(line: string): string {
  const parts = line.trim().split(/\s+/);
  return parts.length >= 5 && parts[2].toUpperCase() === "IN" ? parts.slice(4).join(" ") : line.trim();
}

/** What a firewall answered, as one comparable text: "A 192.0.2.10 | AAAA 2001:db8::1" (sorted); empty when it knows nothing. */
export function answerSignature(row: Pick<DnsResolveRow, "records">): string {
  const items = Object.entries(row.records).flatMap(([type, rec]) => rec.answers.map((a) => `${type} ${answerData(a)}`));
  return [...new Set(items)].sort().join(" | ");
}

/** Do the firewalls that answered say different things? A firewall that answered without any record counts as a different answer. */
export function answersDiffer(rows: DnsResolveRow[]): boolean {
  const signatures = new Set(rows.filter((r) => r.ok).map(answerSignature));
  return signatures.size > 1;
}

/** Forwards that "Test" can reach: enabled, plain (not DNS over TLS) and on port 53, because the test asks the server on that port. */
export function isTestableForward(f: Pick<DnsForward, "kind" | "enabled" | "port">): boolean {
  return f.kind === "forward" && f.enabled && (f.port === null || f.port === 53);
}

export type ForwardTestBlock = "dot" | "port" | "disabled";

/** Why a forward cannot be tested (null = it can). */
export function forwardTestBlock(f: Pick<DnsForward, "kind" | "enabled" | "port">): ForwardTestBlock | null {
  if (f.kind === "dot") return "dot";
  if (!f.enabled) return "disabled";
  return f.port === null || f.port === 53 ? null : "port";
}

/** Does an active blocklist policy exist in the inventory? (The server refuses the test with 409 without one.) */
export function hasActiveBlocklist(dns: Pick<HostDns, "blocklists"> | null): boolean {
  return !!dns && dns.blocklists.some((b) => b.enabled);
}

/** Hit ratio 0..1 as a percentage with one decimal ("88.8"); null without a ratio. */
export function ratioPercent(ratio: number | null): number | null {
  return ratio === null ? null : Math.round(ratio * 1000) / 10;
}

// ── Filter of the entries list (the global search opens the page with ?q=<name>) ────────────────────────────────────

/** Does a live entry of the list match the filter? Name (full name), target address, description and the alias names the inventory knows; case blind,
 *  an empty needle matches everything. Same fields the global search looks at (routers/search.py). */
export function matchesHostRow(row: { hostname: string; domain: string; server: string; description: string }, aliases: string[], query: string): boolean {
  const needle = query.trim().toLowerCase();
  if (!needle) return true;
  return [fqdn(row.hostname, row.domain), row.server, row.description, ...aliases].some((text) => text && text.toLowerCase().includes(needle));
}

// ── Consistency report (WP-19; mirrors schemas/dns.py `DnsConsistency`) ────────────────────────────────────────────────

export type DnsFindingCode =
  | "name_different_targets"
  | "duplicate"
  | "ambiguous_ptr"
  | "override_under_forward"
  | "forward_to_dnsmasq_dns_off"
  | "override_hits_central_alias";

export const DNS_FINDING_CODES: DnsFindingCode[] = [
  "name_different_targets", "duplicate", "ambiguous_ptr", "override_under_forward", "forward_to_dnsmasq_dns_off", "override_hits_central_alias",
];

export interface DnsFindingEntry {
  host_id: string;
  value: string;
}

export interface DnsFinding {
  code: DnsFindingCode;
  name: string;
  rr: string;
  entries: DnsFindingEntry[];
}

/** One entry of the blocklist catalog (1.47 B-7): the address of a well-known list with its license. Never the list itself. */
export interface DnsBlocklistCatalogEntry {
  id: string;
  name: string;
  url: string;
  description: { en: string; de: string };
  license: string;
  license_url: string;
  source_url: string;
  /** The publisher's license has a restriction (for example non-commercial use): the person has to read it before using the list. */
  license_check: boolean;
  note: { en: string; de: string } | null;
}

/** The addresses of a list field (comma separated), trimmed, without empty entries. */
export function listEntries(text: string): string[] {
  return text.split(",").map((e) => e.trim()).filter(Boolean);
}

/** The text of the field `lists` after the chosen catalog addresses were added: what is already there stays, nothing is added twice. */
export function addCatalogUrls(current: string, urls: string[]): string {
  const have = listEntries(current);
  return [...have, ...urls.filter((u, i) => !have.includes(u) && urls.indexOf(u) === i)].join(",");
}

export interface DnsConsistencyHost {
  host_id: string;
  host_name: string;
}

export interface DnsConsistency {
  findings: DnsFinding[];
  checked: DnsConsistencyHost[];
  unchecked: DnsConsistencyHost[];
  /** Rules that were not evaluated for this account (`override_hits_central_alias` without the right `policy.read`). */
  rules_not_checked?: string[];
}

export interface FindingLine {
  hostId: string;
  hostName: string | null;   // null = the firewall is not in the report any more (switched off meanwhile)
  value: string;
}

/** The lines of one finding for display: firewall name (null when unknown), sorted by firewall name, then value; one line per firewall and value. */
export function findingLines(finding: DnsFinding, report: Pick<DnsConsistency, "checked" | "unchecked">): FindingLine[] {
  const names = new Map([...report.checked, ...report.unchecked].map((h) => [h.host_id, h.host_name] as const));
  const seen = new Set<string>();
  const lines: FindingLine[] = [];
  for (const e of finding.entries) {
    const key = `${e.host_id}\u0000${e.value}`;
    if (seen.has(key)) continue;
    seen.add(key);
    lines.push({ hostId: e.host_id, hostName: names.get(e.host_id) ?? null, value: e.value });
  }
  return lines.sort((a, b) => (a.hostName ?? "\uffff").localeCompare(b.hostName ?? "\uffff") || a.value.localeCompare(b.value));
}

/** Stable React key of a finding. */
export function findingKey(f: DnsFinding): string {
  return `${f.code}|${f.name}|${f.rr}`;
}
