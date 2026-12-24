// The table of kinds of the network change dialog, part 1 of 3 (1.44 Phase 2, P2-00): the shapes every kind uses and the kinds that are
// neither DNS nor DHCP. The DNS kinds are in dns.ts, the DHCP kinds in dhcp.ts, the merge in index.ts. The dialog (NetworkChangeModal.tsx) reads
// the merged table and knows no kind by name. A field name here is the firewall's own field name (and the key of `network.field.<name>`).
import type { NetworkKind } from "@/lib/api";

export type FieldType = "text" | "select" | "multiselect" | "check" | "password";
export interface FieldDef {
  name: string;
  type: FieldType;
  // Only shown for these values of another field (e.g. CARP-only settings).
  when?: { field: string; value: string | string[] };
  // i18n key of a short note shown next to the label
  hint?: string;
  // i18n key of the label when the field name alone is ambiguous (`tag` is a VLAN tag in one kind and a DHCP tag in another); default `network.field.<name>`
  label?: string;
  // The firewall refuses the object without a value here (REQUIRED_FIELDS of the backend): the label carries a star and the preview waits for a value (RV33).
  required?: boolean;
  // The firewall only accepts values matching this; checked here so the error comes before the apply step.
  pattern?: RegExp;
  // Greyed out (and not sent) while another field has this value: the firewall would overwrite it anyway (Kea "collect options automatically").
  lockedBy?: { field: string; value: string };
  // Settings forms with many fields (1.46 S1/S2): the section the field is shown under. "advanced" starts folded; a form without any `group` is one flat list.
  // A field without a group in a form that has groups is listed first, with no heading (1.46 V4: the plain fields of a DHCP range, then its IPv6 and RA sections).
  group?: FieldGroupName;
  // Shown only while this holds for the form's values (1.46 V4: the IPv6 fields of a range appear when the start address holds a colon). A hidden field is not sent.
  showIf?: (values: Record<string, string>) => boolean;
  // A value the firewall would take but OPNexus refuses (the bounds of the router advertisements come from RFCs, not from the firewall's model): the hint is the message.
  valid?: (value: string, values: Record<string, string>) => boolean;
  // For a multiselect: whether this option can be chosen together with the ones chosen now (the RA modes combine only in a few ways); a box that cannot is greyed out.
  choiceAllowed?: (chosen: string[], option: string) => boolean;
  // A password field that has a read-only flag next to it (the firewall never sends the secret itself): the name of the field that is "1" while a secret is stored. The dialog
  // shows "stored / not stored" from it and never fills the field (1.46 V2a).
  setFlag?: string;
  // A field that is not a setting of the firewall but a switch of the dialog: it is never sent itself. While it is "1", the fields named in `removes` are locked and sent as "" (1.46 V2a: "Remove the key").
  virtual?: boolean;
  removes?: string[];
}

export type FieldGroupName = "general" | "advanced" | "dhcp" | "ipv6" | "ra";
/** The groups that start folded (a person who opens the form for a common switch does not have to scroll past 30 expert settings). */
export const FOLDED_GROUPS: ReadonlySet<FieldGroupName> = new Set<FieldGroupName>(["advanced"]);

/** The kinds of Unbound (dns.ts) and of the DHCP services (dhcp.ts); every other kind is a "core" kind. Keep in step with NetworkKind (lib/api.ts). */
export type DnsKind = "dns_host" | "dns_forward" | "dns_dot" | "dns_host_alias" | "dns_acl" | "dnsmasq_domain" | "unbound_settings" | "dnsmasq_settings" | "dns_dnsbl";
export type DhcpKind = "dhcp_host" | "kea_subnet" | "kea_reservation" | "dhcp_range" | "kea_option" | "dnsmasq_option" | "dnsmasq_boot" | "dnsmasq_tag" | "kea_settings" | "kea_peer" | "kea_ctrl_agent" | "dhcrelay_relay" | "dhcrelay_dest" | "kea_ddns" | "kea_subnet_ddns";
/** The settings objects (one per firewall, only "set", no uuid; the fields are dotted paths such as "general.dnssec"). Same set as SINGLETON_KINDS in the backend. */
export const SETTINGS_KINDS: ReadonlySet<string> = new Set(["unbound_settings", "dnsmasq_settings", "kea_settings", "kea_ctrl_agent", "kea_ddns"]);
export type CoreKind = Exclude<NetworkKind, DnsKind | DhcpKind>;

export const CORE_KIND_FIELDS: Record<CoreKind, FieldDef[]> = {
  vlan: [
    { name: "if", type: "select" },
    { name: "tag", type: "text" },
    { name: "pcp", type: "select" },
    { name: "descr", type: "text" },
  ],
  vip: [
    { name: "interface", type: "select" },
    { name: "mode", type: "select" },
    { name: "network", type: "text" },
    { name: "vhid", type: "text", when: { field: "mode", value: "carp" } },
    { name: "advbase", type: "text", when: { field: "mode", value: "carp" } },
    { name: "advskew", type: "text", when: { field: "mode", value: "carp" } },
    { name: "password", type: "password", when: { field: "mode", value: "carp" } },
    { name: "descr", type: "text" },
  ],
  gateway: [
    { name: "name", type: "text" },
    { name: "interface", type: "select" },
    { name: "ipprotocol", type: "select" },
    { name: "gateway", type: "text" },
    { name: "defaultgw", type: "check" },
    { name: "monitor_disable", type: "check" },
    { name: "priority", type: "text" },
    { name: "disabled", type: "check" },
    { name: "descr", type: "text" },
  ],
  interface: [
    { name: "if", type: "select" },
    { name: "descr", type: "text", hint: "network.hint.interfaceDescr", pattern: /^[A-Za-z0-9_]{1,255}$/ },
    { name: "enable", type: "check" },
    { name: "type4", type: "select" },
    { name: "ipaddr", type: "text", when: { field: "type4", value: "staticv4" } },
    { name: "gateway", type: "select", when: { field: "type4", value: "staticv4" } },
    { name: "type6", type: "select" },
    { name: "ipaddrv6", type: "text", when: { field: "type6", value: "staticv6" } },
    { name: "gatewayv6", type: "select", when: { field: "type6", value: "staticv6" } },
    { name: "mtu", type: "text" },
    { name: "blockpriv", type: "check" },
    { name: "blockbogons", type: "check" },
    { name: "lock", type: "check" },
  ],
  tunable: [
    { name: "tunable", type: "text" },
    { name: "value", type: "text" },
    { name: "descr", type: "text" },
  ],
  cron_job: [
    { name: "enabled", type: "check" },
    { name: "minutes", type: "text" },
    { name: "hours", type: "text" },
    { name: "days", type: "text" },
    { name: "months", type: "text" },
    { name: "weekdays", type: "text" },
    { name: "who", type: "text" },
    { name: "command", type: "select" },
    { name: "parameters", type: "text" },
    { name: "description", type: "text" },
  ],
  syslog_destination: [
    { name: "enabled", type: "check" },
    { name: "transport", type: "select" },
    { name: "hostname", type: "text" },
    { name: "port", type: "text" },
    { name: "program", type: "text" },
    { name: "level", type: "text" },
    { name: "facility", type: "text" },
    { name: "rfc5424", type: "check" },
    { name: "description", type: "text" },
  ],
  gateway_group: [
    { name: "name", type: "text" },
    { name: "item", type: "text" },
    { name: "item2", type: "text" },
    { name: "item3", type: "text" },
    { name: "item4", type: "text" },
    { name: "item5", type: "text" },
    { name: "trigger", type: "select" },
    { name: "poolopts", type: "select" },
    { name: "descr", type: "text" },
  ],
  lagg: [
    { name: "members", type: "text" },
    { name: "proto", type: "select" },
    { name: "primary_member", type: "text" },
    { name: "lagghash", type: "select" },
    { name: "mtu", type: "text" },
    { name: "descr", type: "text" },
  ],
  bridge: [
    { name: "members", type: "text" },
    { name: "proto", type: "select" },
    { name: "enablestp", type: "check" },
    { name: "linklocal", type: "check" },
    { name: "descr", type: "text" },
  ],
  loopback: [
    { name: "deviceId", type: "text" },
    { name: "description", type: "text" },
  ],
  gre: [
    { name: "local-addr", type: "text" },
    { name: "remote-addr", type: "text" },
    { name: "tunnel-local-addr", type: "text" },
    { name: "tunnel-remote-addr", type: "text" },
    { name: "tunnel-remote-net", type: "text" },
    { name: "descr", type: "text" },
  ],
  gif: [
    { name: "local-addr", type: "text" },
    { name: "remote-addr", type: "text" },
    { name: "tunnel-local-addr", type: "text" },
    { name: "tunnel-remote-addr", type: "text" },
    { name: "tunnel-remote-net", type: "text" },
    { name: "descr", type: "text" },
  ],
  vxlan: [
    { name: "deviceId", type: "text" },
    { name: "vxlanid", type: "text" },
    { name: "vxlanlocal", type: "text" },
    { name: "vxlanlocalport", type: "text" },
    { name: "vxlanremote", type: "text" },
    { name: "vxlanremoteport", type: "text" },
    { name: "vxlangroup", type: "text" },
    { name: "vxlandev", type: "select" },
  ],
  route: [
    { name: "network", type: "text", label: "network.field.routeNetwork" },
    { name: "gateway", type: "select" },
    { name: "enabled", type: "check" },
    { name: "descr", type: "text" },
  ],
};
