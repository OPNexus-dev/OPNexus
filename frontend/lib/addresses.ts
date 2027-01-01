// Types and helpers of the address overview (1.44 Phase 2, P2-11). The answers come from the caches of the server; the lease search is live and is
// never kept (no storage, no URL: the page holds it in component state only).
import { NetLease } from "@/lib/dhcp";
import { subPageHref } from "@/lib/networkSubpages";

export type AddressSource = "interface" | "vip" | "kea_reservation" | "dnsmasq_host" | "isc_staticmap" | "dns_override" | "nat_target" | "firewall";

export interface AddressHit {
  address: string;
  /** Only for an account with hosts.leases. */
  mac: string | null;
  name: string;
  description: string;
  host_id: string | null;
  host_name: string | null;
  source: AddressSource;
  /** uuid or identifier of the object; "port-forward:<id>" or "one-to-one:<id>" for a NAT target. */
  object_ref: string;
}

export interface AddressSourceInfo {
  host_id: string;
  host_name: string;
  fetched_at: string | null;
  isc_state: string;
  isc_backup_at: string | null;
  error: string | null;
}

export interface AddressSearch { hits: AddressHit[]; truncated: boolean; personal_data_included: boolean; sources: AddressSourceInfo[] }
export interface AddressLeaseHit { host_id: string; host_name: string; lease: NetLease }
export interface AddressLeaseSearch { hits: AddressLeaseHit[]; truncated: boolean; unavailable: string[]; throttled: string[] }

export type AddressConflictId = "addr.same_ip_two_macs_in_cluster" | "addr.same_ip_two_macs_on_firewall" | "addr.dhcp_two_servers_same_net" | "addr.reservation_is_firewall_address" | "dns.name_collision";
export interface AddressConflict { id: AddressConflictId; severity: "warning" | "info"; host_ids: string[]; params: Record<string, string | number | string[]> }
export interface AddressConflicts { conflicts: AddressConflict[]; personal_data_included: boolean; sources: AddressSourceInfo[] }

export interface FreeAddresses { subnet: string; addresses: string[]; basis: "config_only" | "with_leases" | "leases_throttled" | "leases_unavailable"; fetched_at: string | null; hosts?: string[] }
export interface KnownNetwork { network: string; hosts: string[]; wan?: boolean }

const NAT_PAGE: Record<string, string> = { "one-to-one": "/nat/one-to-one", "outbound-nat": "/nat/outbound", npt: "/nat/npt" };

/** Where the object of a hit lives: the page that shows it, narrowed to its firewall where the page knows `?host=`. */
export function hitHref(hit: AddressHit): string {
  const host = hit.host_id ? `host=${encodeURIComponent(hit.host_id)}` : "";
  switch (hit.source) {
    case "interface": return `/network/interfaces?${host}`;
    case "vip": return `/network/vips?${host}`;
    case "kea_reservation":
    case "dnsmasq_host":
    case "isc_staticmap": return `${subPageHref("dhcp", "assignments")}?${host}`;
    case "dns_override": return `/network/dns?${host}&q=${encodeURIComponent(hit.name)}`;
    case "firewall": return `/hosts/${hit.host_id}`;
    case "nat_target": {
      const [type, id] = hit.object_ref.split(":");
      return `${NAT_PAGE[type] ?? "/nat"}?rule=${encodeURIComponent(id ?? "")}`;
    }
  }
}

/** The query a row offers for the live lease search: its address (never a name or a MAC address). */
export function leaseQueryFor(hit: AddressHit): string {
  return hit.address;
}

export const MAX_LEASE_HOSTS = 10;
