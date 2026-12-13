// Mirrors schemas/dns.py (DnsLiveCheck, DnsUpstream, DnsLocalData), 1.44 Phase 2, P2-12. Nothing here is stored.

/** After a host override was applied: what the firewall's own Unbound answers now. `match` null = not checked. Never part of `verified`. */
export interface DnsLiveCheck {
  name: string;
  record_type: string;
  expected: string;
  answered: string[];
  match: boolean | null;
  /** P2-18: "blocklist" = the answer of the blocklist test (`answered` is Block or Pass), not of a lookup. */
  check?: "lookup" | "blocklist";
}

export interface DnsUpstream {
  address: string;
  kind: "forward" | "dot";
  domain: string;
  /** false = the address is not in the infra cache of Unbound (it has not answered so far). */
  known: boolean;
  state: "ok" | "lame" | "timeout" | "unknown";
  timeouts?: number;
  rtt_ms: number | null;
  ttl_s: number | null;
}

export interface DnsUpstreams {
  host_id: string;
  status: "ok" | "none" | "unavailable";
  rows: DnsUpstream[];
}

export interface DnsLocalRow {
  name: string;
  ttl: string;
  rrtype: string;
  value: string;
}

export interface DnsLocalData {
  rows: DnsLocalRow[];
  total: number;
  truncated: boolean;
}

/** The key of the text for a live check: "works", "differs" or "unchecked". */
export function liveCheckKey(check: DnsLiveCheck): "works" | "differs" | "unchecked" {
  return check.match === true ? "works" : check.match === false ? "differs" : "unchecked";
}

/** The i18n prefix of the texts of a live check: a blocklist policy has its own (the lookup texts say "answers", the blocklist test says "blocked"). */
export function liveCheckBase(check: DnsLiveCheck): string {
  return check.check === "blocklist" ? "network.change.blocklistCheck" : "network.change.liveCheck";
}
