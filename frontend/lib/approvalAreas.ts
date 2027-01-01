import type { NetworkKind } from "@/lib/api";

/**
 * The areas of the four-eyes duty (1.47, Q-1): the kinds of change the settings can take out of the duty. The same tables as the server's
 * `approval_registry` (APPROVAL_AREAS, AREA_OF_KIND, NETWORK_KIND_AREA); scripts/check_approval_areas.py compares them and runs in the release gate.
 * This is only used for LABELS ("Roll out" or "Request approval"): the server decides every call itself, an unknown area is the strict case.
 */
export const APPROVAL_AREAS = ["policy", "vpn", "certificates", "network", "accounts", "system", "plugins", "ids"] as const;
export type ApprovalArea = (typeof APPROVAL_AREAS)[number];

/** Register route kind -> area (every kind except the two network kinds, whose area is the kind of the change). */
export const AREA_OF_KIND: Record<string, ApprovalArea> = {
  rule: "policy",
  alias: "policy",
  category: "policy",
  port_forward: "policy",
  one_to_one: "policy",
  outbound_nat: "policy",
  npt: "policy",
  hierarchy_rule: "policy",
  hierarchy_group: "policy",
  rule_order: "policy",
  ids_profile: "ids",
  ids_rollout: "ids",
  ipsec: "vpn",
  openvpn: "vpn",
  wireguard: "vpn",
  certificate: "certificates",
  acme_account: "certificates",
  acme_request: "certificates",
  ha_sync: "network",
  dhcp_lease: "network",
  plugin_job: "plugins",
  setting_rollout: "system",
  baseline_fix: "policy",
  fw_account: "accounts",
  fw_group: "accounts",
};

/** Kind of a network change -> area. A `Record` over `NetworkKind`: a kind added to the type without an area does not compile. */
export const NETWORK_KIND_AREA: Record<NetworkKind, ApprovalArea> = {
  vlan: "network",
  vip: "network",
  gateway: "network",
  route: "network",
  interface: "network",
  gateway_group: "network",
  lagg: "network",
  bridge: "network",
  loopback: "network",
  gre: "network",
  gif: "network",
  vxlan: "network",
  dns_host: "network",
  dns_forward: "network",
  dns_dot: "network",
  dns_host_alias: "network",
  dns_acl: "network",
  dnsmasq_domain: "network",
  dns_dnsbl: "network",
  unbound_settings: "network",
  dnsmasq_settings: "network",
  dhcp_host: "network",
  dhcp_range: "network",
  kea_subnet: "network",
  kea_reservation: "network",
  kea_option: "network",
  kea_settings: "network",
  kea_ctrl_agent: "network",
  kea_peer: "network",
  kea_ddns: "network",
  kea_subnet_ddns: "network",
  dnsmasq_option: "network",
  dnsmasq_boot: "network",
  dnsmasq_tag: "network",
  dhcrelay_relay: "network",
  dhcrelay_dest: "network",
  tunable: "system",
  cron_job: "system",
  syslog_destination: "system",
};

/** The area of one network change (by its kind), or undefined = unknown = strict. */
export function areaOfNetworkKind(kind: string | null | undefined): ApprovalArea | undefined {
  return kind && Object.prototype.hasOwnProperty.call(NETWORK_KIND_AREA, kind) ? NETWORK_KIND_AREA[kind as NetworkKind] : undefined;
}

/** The areas of the rows of a batch: undefined in the list for a kind nobody knows (strict); an empty batch is unknown too. */
export function areasOfNetworkBatch(rows: readonly { kind: string }[]): (ApprovalArea | undefined)[] {
  return rows.length === 0 ? [undefined] : rows.map((row) => areaOfNetworkKind(row.kind));
}

/** Guarded Change: the area follows the type of the change (server: `approval_registry.GUARDED_CHANGE_TYPE_AREA`); a change without a type is a rule. */
const GUARDED_CHANGE_TYPE_AREA: Record<string, ApprovalArea> = {
  rule: "policy",
  alias: "policy",
  route: "network",
  gateway: "network",
  interface_ip: "network",
  vip: "network",
  vlan_interface: "network",
  wireguard_peer: "vpn",
};

/** The area of one Guarded Change change, or undefined = unknown = strict. A change set: ask with the areas of all its parts. */
export function areaOfGuardedChange(type: string | null | undefined): ApprovalArea | undefined {
  const named = type || "rule";
  return Object.prototype.hasOwnProperty.call(GUARDED_CHANGE_TYPE_AREA, named) ? GUARDED_CHANGE_TYPE_AREA[named] : undefined;
}
