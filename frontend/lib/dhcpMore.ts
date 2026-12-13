// Types of the inventory "More DHCP services" (1.44 Phase 2, P2-10): router advertisements, DHCP relay, Kea DHCPv6 and DDNS. Read only.
// The server sends named fields only; the DDNS keys are never part of it.

/** "ok", or "unavailable" when the firewall refused the section (403), does not have it (404) or answered something unusable. */
export type MoreStatus = "ok" | "unavailable";

export interface MoreRa { enabled: boolean; interface: string; mode: string; rdnss: string; dnssl: string; preference: string; min_interval: string; max_interval: string }
export interface MoreRelay { enabled: boolean; interface: string; destination: string; agent_info: boolean }
export interface MoreRelayDest { name: string; servers: string[] }
export interface MoreDdnsZone { forward_zone: string; reverse_zone: string; dns_server: string; dns_port: number | null }
export interface MoreKeaV6Subnet { subnet: string; pools: string; interface: string; description: string; ddns: MoreDdnsZone | null }
export interface MoreV4Ddns { subnet: string; ddns: MoreDdnsZone }
export interface MoreDnsmasqRa { interface: string; start_addr: string; end_addr: string; constructor: string; mode: string; prefix_len: string; ra_mode: string }

export interface DhcpMore {
  host_id: string;
  ra: { status: MoreStatus; rows: MoreRa[] };
  relay: { status: MoreStatus; rows: MoreRelay[]; destinations: MoreRelayDest[] };
  kea_v6: { status: MoreStatus; enabled: boolean | null; interfaces: string[]; subnets: MoreKeaV6Subnet[] };
  kea_ddns: { status: MoreStatus; enabled: boolean | null; server_ip: string; server_port: number | null };
  kea_v4_ddns: { status: MoreStatus; rows: MoreV4Ddns[] };
  dnsmasq_ra: { status: MoreStatus; rows: MoreDnsmasqRa[] };
}

/** The sections of the card in the order shown; each has a title under network.dhcp.more.<key>.title. */
export const MORE_SECTIONS = ["ra", "relay", "kea_v6", "kea_ddns", "dnsmasq_ra"] as const;
export type MoreSection = (typeof MORE_SECTIONS)[number];

/** "forward / reverse zone via server:port" for the line of a subnet; empty parts are left out. */
export function zoneText(z: MoreDdnsZone): string {
  const zones = [z.forward_zone, z.reverse_zone].filter(Boolean).join(" / ");
  const server = z.dns_server ? (z.dns_port ? `${z.dns_server}:${z.dns_port}` : z.dns_server) : "";
  return [zones, server && `→ ${server}`].filter(Boolean).join(" ");
}
