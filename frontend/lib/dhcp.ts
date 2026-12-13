// Types and small helpers of the DHCP strand, 1.44 (R31).
// New DHCP types go here, not into lib/api.ts (plan 1.44, section 3.1); the calls themselves sit in the `// ── DHCP (1.44)` block of api.ts.
import type { HostNetwork, NetworkKind } from "@/lib/api";

/** State of one DHCP service; null = could not be read (never shown as "no"). */
export interface DhcpServiceState {
  installed: boolean | null;
  enabled: boolean | null;
  running: boolean | null;
  interfaces: string[];
}

export type DhcpBackend = "dnsmasq" | "kea" | "isc" | "mixed" | "none" | "unknown";

export interface DhcpServices {
  backend: DhcpBackend;
  dnsmasq: DhcpServiceState;
  kea: DhcpServiceState;
  isc: DhcpServiceState;
  unavailable: string[];
}

export interface DhcpOverview {
  host_id: string;
  services: DhcpServices;
  /** WP-14: the ISC configuration (config.xml), only when the ISC plugin is installed. */
  isc?: IscConfig | null;
  isc_status?: "none" | "ok" | "throttled" | "unavailable";
  /** P2-09: the Kea HA settings (null: no Kea or not readable, see kea_ha_status). */
  kea_ha?: KeaHa | null;
  kea_ha_status?: "none" | "ok" | "unavailable";
}

// ── Kea high availability (P2-09): configuration only ──
export interface KeaPeer { name: string; role: string; url_host: string; url_port: number | null }
export interface KeaHa { enabled: boolean; this_server_name_effective: string; explicit_name: boolean; peers: KeaPeer[] }

/** One check of the Kea HA settings; `params` depends on the check (see `keaHaDetails`). */
export interface KeaHaFinding { id: string; severity: CheckSeverity; passed: boolean | null; params: Record<string, unknown> }
export interface KeaHaNode { host_id: string; status: "none" | "ok" | "unavailable"; kea_ha: KeaHa | null; findings: KeaHaFinding[] }
export interface KeaHaClusterNode { host_id: string; host_name: string; status: "none" | "ok" | "unavailable"; kea_ha: KeaHa | null }
export interface KeaHaCluster { cluster_name: string; nodes: KeaHaClusterNode[]; compared: string[]; unreachable: string[]; findings: KeaHaFinding[] }

/** Every id and reason the card builds a text from: a test pins them against both catalogues. */
export const KEA_HA_KEYS = [
  "single_peer", "roles", "name_not_in_peers", "enabled_without_kea", "same_name", "peers_differ", "enabled_on_one_node", "url_not_a_node", "lease_skew",
  "not_in_config_sync",
] as const;
export const KEA_HA_REASONS = ["name_unknown", "kea_state_unknown", "addresses_unknown", "peer_url_is_name", "no_samples", "sync_unknown", "ha_off_on_a_node"] as const;

/** "kea_ha.same_name" -> "same_name". */
export const keaHaKey = (id: string) => id.replace(/^kea_ha\./, "");

/** The detail lines of one found check as [text key, params]; the numbers and names come from the server's `params`, nothing is made up. */
export function keaHaDetails(f: KeaHaFinding): Array<[string, Record<string, string | number>]> {
  const p = f.params;
  const list = (v: unknown) => (Array.isArray(v) ? v.map(String).join(", ") : "");
  const items = Array.isArray(p.items) ? (p.items as Array<Record<string, unknown>>) : [];
  const key = keaHaKey(f.id);
  switch (key) {
    case "single_peer": return [["network.dhcp.keaHa.detail.single_peer", { peers: Number(p.peers ?? 0) }]];
    case "roles": return [["network.dhcp.keaHa.detail.roles", { primary: Number(p.primary ?? 0), standby: Number(p.standby ?? 0), peers: Number(p.peers ?? 0) }]];
    case "name_not_in_peers": return [["network.dhcp.keaHa.detail.name_not_in_peers", { name: String(p.name ?? "") }]];
    case "same_name": return items.map((i) => ["network.dhcp.keaHa.detail.same_name", { name: String(i.name ?? ""), nodes: list(i.nodes) }]);
    case "peers_differ": {
      const nodes = (p.nodes && typeof p.nodes === "object" ? p.nodes : {}) as Record<string, number>;
      return [["network.dhcp.keaHa.detail.peers_differ", { nodes: Object.entries(nodes).map(([n, c]) => `${n}: ${c}`).join(", ") }]];
    }
    case "enabled_on_one_node": return [["network.dhcp.keaHa.detail.enabled_on_one_node", { on: list(p.on), off: list(p.off) }]];
    case "url_not_a_node": return items.map((i) => ["network.dhcp.keaHa.detail.url_not_a_node", { peer: String(i.peer ?? ""), host: String(i.url_host ?? "") }]);
    case "lease_skew": {
      const leases = (items[0]?.leases && typeof items[0].leases === "object" ? items[0].leases : {}) as Record<string, number>;
      return [["network.dhcp.keaHa.detail.lease_skew", { leases: Object.entries(leases).map(([n, c]) => `${n}: ${c}`).join(", ") }]];
    }
    default: return [];
  }
}

// ── Leases (WP-14): personal data. Held in component state only: never written to storage, never put into a URL. ──
export interface NetLease {
  backend: "dnsmasq" | "kea" | "isc";
  interface: string;
  address: string;
  mac: string;
  vendor: string;
  hostname: string;
  /** ISO time; null = unknown or no expiry. */
  expires_at: string | null;
  kind: "dynamic" | "static";
  /** Only ISC knows (ARP); null for the others. */
  online: boolean | null;
  reservation_ref: string | null;
}

export interface LeaseList {
  rows: NetLease[];
  /** total, shown, truncated (1 = cut at the row limit), skipped, inactive. */
  stats: Record<string, number>;
  unavailable: string[];
}

export interface IscStaticMap { mac: string; ipaddr: string; hostname: string; description: string; own_dns: boolean }
export interface IscInterface {
  if_: string; enabled: boolean; range_from: string; range_to: string; default_lease: number | null; max_lease: number | null;
  domain: string; dns_servers: string[]; gateway: string; staticmaps: IscStaticMap[];
}
export interface IscConfig { interfaces: IscInterface[]; staticmaps_hidden: boolean }

export interface LeaseFilter { interface: string; kind: string; text: string }
export const NO_LEASE_FILTER: LeaseFilter = { interface: "", kind: "", text: "" };

/** Interface, kind and free text (address, MAC, name, vendor; case-insensitive) narrow the table; all three together. Runs in the browser:
 *  the text never goes to the server, so no name ends up in a request URL or an access log. */
export function filterLeases(rows: NetLease[], filter: LeaseFilter): NetLease[] {
  const needle = filter.text.trim().toLowerCase();
  return rows.filter(
    (r) =>
      (!filter.interface || r.interface === filter.interface) &&
      (!filter.kind || r.kind === filter.kind) &&
      (!needle || [r.address, r.mac, r.hostname, r.vendor].some((v) => v.toLowerCase().includes(needle))),
  );
}

export const DHCP_SERVICES = ["dnsmasq", "kea", "isc"] as const;
export type DhcpServiceName = (typeof DHCP_SERVICES)[number];

// ── Check catalogue (WP-16): configuration only, no lease and no MAC address in any finding. ──
export type CheckSeverity = "error" | "warning" | "info";

/** One check. `passed`: true = nothing found, false = found, null = could not be decided (`params.reason` says why). */
export interface DhcpFinding {
  id: string;
  severity: CheckSeverity;
  passed: boolean | null;
  params: CheckParams;
}

/** The object a finding is about. Reservations of ISC name only the interface for a caller without `hosts.leases`. */
export interface CheckRef {
  service: DhcpServiceName;
  kind: "dhcp_range" | "dhcp_host" | "kea_subnet" | "kea_reservation" | "kea_option" | "isc_range" | "isc_staticmap";
  uuid?: string;
  interface?: string;
  address?: string;
  text?: string;
}

/** One entry of `params.items`: a reference plus what the single check adds (pairs, reasons, counts of an orphaned service). */
export interface CheckItem extends Partial<CheckRef> {
  a?: CheckRef;
  b?: CheckRef;
  n?: number;
  reason?: string;
  own?: string;
  pool?: string;
  lease_service?: string;
  with?: string;       // kea_and_dnsmasq, isc_and_other: the other service that is on together with `service`
  ranges?: number;
  reservations?: number;
}

export interface CheckParams {
  count?: number;
  of?: number;
  more?: number;
  items?: CheckItem[];
  reason?: string;
  sections?: string[];
}

export interface DhcpChecks {
  host_id: string;
  findings: DhcpFinding[];
  backend: string;
  isc_status: "none" | "ok" | "throttled" | "unavailable";
  unavailable: string[];
}

/** "dhcp.range_overlap" -> "range_overlap" (the key under network.dhcp.checks.*). */
export const checkKey = (id: string) => id.replace(/^dhcp\./, "");

const SEVERITY_ORDER: Record<CheckSeverity, number> = { error: 0, warning: 1, info: 2 };

/** Findings that were found (errors first), those that could not be decided, those that passed; the order of the catalogue within a group. */
export function groupFindings(findings: DhcpFinding[]): { found: DhcpFinding[]; undecided: DhcpFinding[]; passed: DhcpFinding[] } {
  const found = findings.filter((f) => f.passed === false).sort((x, y) => SEVERITY_ORDER[x.severity] - SEVERITY_ORDER[y.severity]);
  return { found, undecided: findings.filter((f) => f.passed === null), passed: findings.filter((f) => f.passed === true) };
}

/** The objects an item points at (a pair gives two); the page scrolls to the row with this uuid or to the ISC section. */
export function itemRefs(item: CheckItem): CheckRef[] {
  if (item.a || item.b) return [item.a, item.b].filter((r): r is CheckRef => !!r);
  return item.service && item.kind ? [item as CheckRef] : [];
}

/** The value a row of the DHCP tables carries in `data-row-id`, or null for what has no row of its own (ISC). */
export const refRowId = (ref: CheckRef): string | null => (ref.uuid ? ref.uuid : null);

/** Every key under network.dhcp.checks that the card builds from data (an id, a reason, a kind): a test pins them against both catalogues. */
export const CHECK_KEYS = [
  "range_outside_interface_net", "pool_outside_subnet", "range_overlap", "reservation_outside_subnet", "reservation_in_pool", "reservation_lease_conflict",
  "duplicate_mac_same_net", "duplicate_ip", "reservation_collides_interface_or_vip", "reservation_no_ip", "orphan_config", "kea_autocollect",
  "device_holds_other_address",
  "option_unused", "boot_without_tftp", "kea_and_dnsmasq", "isc_and_other",
] as const;
export const CHECK_REASONS = ["needs_hosts_leases", "throttled", "leases_unavailable", "leases_truncated", "section_unavailable", "field_unknown", "unknown", "not_read", "refs_incomplete"] as const;
export const CHECK_KINDS = ["dhcp_range", "dhcp_host", "kea_subnet", "kea_reservation", "kea_option", "isc_range", "isc_staticmap"] as const;
export const CHECK_ITEM_REASONS = ["outside", "no_ipv4"] as const;
export const CHECK_OWN = ["interface", "vip"] as const;

// ── "Take over a lease" (WP-18): a lease becomes the starting point of the normal change dialog for a reservation. ──

/** The reservation form's kind and its start values for one lease. Personal data: it is held in component state like the lease itself, never stored or put in a URL. */
export interface LeasePreset {
  kind: Extract<NetworkKind, "dhcp_host" | "kea_reservation">;
  preset: Record<string, string>;
}

/** Whether the IPv4 address lies in the CIDR network (both written as dotted quads); false for anything that is no IPv4. */
export function ipv4InSubnet(address: string, cidr: string): boolean {
  const octets = (text: string) => {
    const parts = text.split(".");
    if (parts.length !== 4 || !parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)) return null;
    return parts.reduce((acc, p) => acc * 256 + Number(p), 0);
  };
  const [net, bits, extra] = cidr.trim().split("/");
  const size = Number(bits);
  const base = octets(net);
  const ip = octets(address.trim());
  if (extra !== undefined || bits === undefined || !/^\d{1,2}$/.test(bits) || size > 32 || base === null || ip === null) return false;
  const block = 2 ** (32 - size);
  return Math.floor(ip / block) === Math.floor(base / block);
}

/**
 * The reservation a lease would become: dnsmasq gives a `dhcp_host`, Kea a `kea_reservation` in the subnet the address lies in; ISC gives
 * null (its configuration is read only), as does a lease without a MAC address (a reservation needs one) and a Kea lease whose address is in
 * none of the firewall's Kea subnets (the reservation could not be saved).
 */
export function leaseToPreset(lease: NetLease, network: Pick<HostNetwork, "kea_subnets">): LeasePreset | null {
  if (!lease.address || !lease.mac) return null;
  if (lease.backend === "dnsmasq") {
    return { kind: "dhcp_host", preset: { ip: lease.address, hwaddr: lease.mac, ...(lease.hostname ? { host: lease.hostname } : {}) } };
  }
  if (lease.backend === "kea") {
    const subnet = network.kea_subnets.find((s) => ipv4InSubnet(lease.address, s.subnet));
    if (!subnet) return null;
    return { kind: "kea_reservation", preset: { subnet: subnet.uuid, ip_address: lease.address, hw_address: lease.mac, ...(lease.hostname ? { hostname: lease.hostname } : {}) } };
  }
  return null;
}
