// Mirrors schemas/dns_core.py (1.46 S3-1 and S3-2): who uses a firewall as DNS server, by its configuration, and the test that it answers.
// Read only; nothing here is stored. The result holds networks, interface names, firewall names and counts, never a client address or a MAC address.

export type CoreSource = "dnsmasq" | "dnsmasq6" | "kea" | "kea6" | "isc" | "radvd";
export type CoreTarget = "firewall" | "other" | "system" | "none" | "unknown";

export interface CoreAddress {
  address: string;
  kind: "static" | "dynamic" | "vip" | "unknown";
  vhid: string | null;
}

export interface CoreAnswer {
  service: "unbound" | "dnsmasq";
  port: number;
}

export interface CoreGives {
  source: CoreSource;
  family: "v4" | "v6";
  target: CoreTarget;
  automatic: boolean;
  servers: string[];
  /** null = whether the service runs is not known. */
  active: boolean | null;
  detail: string;
}

export interface CoreInterface {
  identifier: string;
  label: string;
  addresses: CoreAddress[];
  answers: CoreAnswer[];
  other_ports: CoreAnswer[];
  gives: CoreGives[];
  dhcp_excluded: boolean;
  told_but_unserved: boolean;
}

export interface CoreUnbound {
  enabled: boolean;
  port: number;
  interfaces: string[];
  outgoing_interfaces: string[] | null;
}

export interface CoreDnsmasq {
  enabled: boolean;
  port: number | null;
  /** Shown only: OPNsense computes it from `port` (empty = 53, 0 = no DNS); it is no switch. */
  dns_port: number;
  interfaces: string[] | null;
  no_dhcp_interfaces: string[] | null;
}

export interface CoreLoopbackForward {
  origin: "unbound" | "dnsmasq";
  domain: string;
  server: string;
  port: number;
  served_by: "unbound" | "dnsmasq" | "nobody";
}

export interface CoreOtherFirewall {
  host_id: string;
  host_name: string;
  partner: boolean;
  via: "forward" | "dot" | "system";
  domain: string;
  address: string;
  port: number | null;
  answered: boolean | null;
  as_of: string | null;
}

export interface CoreSelf {
  source: "backup" | "none" | "unreadable";
  backup_at: string | null;
  local_resolver_first: boolean | null;
  system_servers: string[];
  hostname: string;
  domain: string;
}

export interface CoreOpnexus {
  by_name: boolean;
  name: string;
  name_is_local: boolean | null;
  source_address: string | null;
  source_network_interface: string | null;
  source_network_told_firewall: boolean | null;
}

export interface CoreCounts {
  interfaces: number;
  told_firewall: number;
  answering: number;
  told_but_unserved: number;
  other_firewalls: number;
}

export interface DnsCoreUsage {
  host_id: string;
  host_name: string;
  generated_at: string;
  inventory_at: string | null;
  unbound: CoreUnbound | null;
  dnsmasq: CoreDnsmasq | null;
  interfaces: CoreInterface[];
  loopback_answers: CoreAnswer[];
  loopback_forwards: CoreLoopbackForward[];
  others: CoreOtherFirewall[];
  others_unread: number;
  firewall_self: CoreSelf;
  opnexus: CoreOpnexus;
  counts: CoreCounts;
  unread: string[];
  not_seen: string[];
}

export type CoreProbeResult = "answered" | "no_answer" | "not_checked";

export interface CoreProbeTarget {
  address: string;
  label: string;
  result: CoreProbeResult;
  has_record: boolean | null;
  milliseconds: number | null;
  message: string;
}

export interface CoreProbe {
  host_id: string;
  host_name: string;
  name: string;
  name_source: "own" | "override" | "none";
  targets: CoreProbeTarget[];
  performed_at: string;
  reason: "no_name" | "forbidden" | "unreadable" | null;
}

/** The part of a message of the firewall that is a fixed code of OPNexus ("deadline", "unreachable", "forbidden", "rejected: ..."), or "" for the firewall's own text. */
export function probeMessageCode(message: string): "deadline" | "unreachable" | "forbidden" | "rejected" | "" {
  if (message === "deadline" || message === "unreachable" || message === "forbidden") return message;
  return message.startsWith("rejected") ? "rejected" : "";
}

/** The interface label with its first address, for a row title. */
export function firstAddress(row: CoreInterface): string {
  return row.addresses.find((a) => a.kind !== "vip")?.address ?? row.addresses[0]?.address ?? "";
}

/** Does any active service of this network tell its clients to use the firewall? */
export function toldToUseFirewall(row: CoreInterface): boolean {
  return row.gives.some((g) => g.target === "firewall" && g.active !== false);
}
