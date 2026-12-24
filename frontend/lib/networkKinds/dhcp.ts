// The DHCP kinds of the network change dialog (1.44 Phase 2, P2-00): dnsmasq hosts and ranges, Kea subnets and reservations. Part 3 of 3, see core.ts.
import type { DhcpKind, FieldDef } from "./core";

/** "Collect options automatically" (Kea): while it is on, the firewall overwrites routers, DNS servers and NTP servers, so those fields are locked. */
const AUTOCOLLECT = { field: "option_data_autocollect", value: "1" };

// 1.46 V4: the rules of the IPv6 and router advertisement (RA) fields of a dnsmasq range. The bounds are OPNexus's own, stricter than the firewall's model (RFC 8200 for the MTU,
// RFC 4861 for the interval and the lifetime); the server checks the same (dhcp_range_v6.py) and refuses what this lets through.
export const RA_MTU: [number, number] = [1280, 65535];
export const RA_INTERVAL: [number, number] = [4, 1800];
export const RA_LIFETIME_MAX = 9000;
/** The RA modes that can be chosen together (the firewall's list, Dnsmasq.php): in pairs or all three of slaac, ra-names and ra-stateless. The others only alone. */
const RA_COMBINABLE = ["slaac", "ra-names", "ra-stateless"];

const isV6 = (values: Record<string, string>) => (values.start_addr ?? "").includes(":");
const hasRa = (values: Record<string, string>) => isV6(values) && (values.ra_mode ?? "") !== "";
const inRange = (value: string, [low, high]: [number, number]) => /^[1-9][0-9]*$/.test(value) && Number(value) >= low && Number(value) <= high;

/** Whether `option` can be added to the RA modes chosen now (nothing chosen: any; otherwise only the three that combine, and only with each other). */
export function raModeAllowed(chosen: string[], option: string): boolean {
  if (chosen.length === 0) return true;
  return RA_COMBINABLE.includes(option) && chosen.every((c) => RA_COMBINABLE.includes(c));
}
/** A prefix length is 1 to 64, and 64 while router advertisements are used. */
function prefixOk(value: string, values: Record<string, string>): boolean {
  return inRange(value, [1, 64]) && ((values.ra_mode ?? "") === "" || Number(value) === 64);
}
/** An interval is 4 to 1800 seconds, and not above the lifetime (1200 when empty; a lifetime of 0 allows any interval). */
function intervalOk(value: string, values: Record<string, string>): boolean {
  if (!inRange(value, RA_INTERVAL)) return false;
  const lifetime = values.ra_router_lifetime ?? "";
  return lifetime === "" ? Number(value) <= 1200 : Number(lifetime) === 0 || Number(value) <= Number(lifetime);
}
/** A lifetime is 0 (this firewall is not a default router) or at least the interval (60 when empty) and at most 9000. */
function lifetimeOk(value: string, values: Record<string, string>): boolean {
  const seconds = Number(value);
  if (!/^(0|[1-9][0-9]{0,3})$/.test(value) || seconds > RA_LIFETIME_MAX) return false;
  return seconds === 0 || seconds >= (Number(values.ra_interval) || 60);
}

export const DHCP_KIND_FIELDS: Record<DhcpKind, FieldDef[]> = {
  dhcp_host: [
    { name: "host", type: "text" },
    { name: "domain", type: "text" },
    { name: "ip", type: "text" },
    { name: "hwaddr", type: "text" },
    { name: "client_id", type: "text" },
    { name: "lease_time", type: "text" },
    { name: "local", type: "check" },
    { name: "ignore", type: "check" },
    // 1.46 S2: more names for the host (CNAMEs and aliases), the tag it sets for DHCP options, a comment
    { name: "cnames", type: "text", hint: "network.hint.dnsmasqNames" },
    { name: "aliases", type: "text", hint: "network.hint.dnsmasqNames" },
    { name: "set_tag", type: "select", label: "network.field.setTag" },
    { name: "comments", type: "text" },
    { name: "descr", type: "text" },
  ],
  kea_subnet: [
    { name: "subnet", type: "text" },
    { name: "pools", type: "text" },
    { name: "option_data_autocollect", type: "check" },
    { name: "option_data.routers", type: "text", lockedBy: AUTOCOLLECT },
    { name: "option_data.domain_name_servers", type: "text", lockedBy: AUTOCOLLECT },
    { name: "option_data.domain_name", type: "text" },   // not overwritten by "collect automatically" (KeaDhcpv4::setNodes 26.7.10, live 1.44)
    { name: "option_data.ntp_servers", type: "text", lockedBy: AUTOCOLLECT },
    { name: "valid_lifetime", type: "text" },
    { name: "next_server", type: "text" },
    { name: "description", type: "text" },
    // P2-14: options and network boot (field names of KeaDhcpv4.xml; `match-client-id` and `ping_check` are unchecked against a live firewall until L-B2)
    { name: "option_data.domain_search", type: "text" },
    { name: "option_data.time_servers", type: "text" },
    { name: "option_data.classless_static_route", type: "text" },
    { name: "option_data.static_routes", type: "text" },
    { name: "option_data.tftp_server_name", type: "text", hint: "network.hint.bootField" },
    { name: "option_data.boot_file_name", type: "text", hint: "network.hint.bootField" },
    { name: "match-client-id", type: "check" },
    { name: "ping_check", type: "check" },
    { name: "option", type: "multiselect", label: "network.field.ownOptions", hint: "network.hint.ownOptions" },
    // 1.46 K6 (KeaDhcpv4.xml 26.7.10; the choices come from the firewall's own form). UNCHECKED live: see the list "to check" of 1.46 K6.
    { name: "interface", type: "select", hint: "network.hint.keaSubnetInterface" },
    { name: "match_code", type: "select" },
    { name: "match_encoding", type: "select" },
    { name: "match_data", type: "text" },
    { name: "allocator", type: "select", hint: "network.hint.keaAllocator" },
    { name: "option_data.v6_only_preferred", type: "text", hint: "network.hint.keaV6Only", pattern: /^[0-9]{1,10}$/ },
    { name: "option_data.v4_dnr", type: "text", hint: "network.hint.keaDnr", pattern: /^[^"\n\r]{0,255}$/ },
  ],
  kea_reservation: [
    { name: "subnet", type: "select" },
    { name: "ip_address", type: "text" },
    { name: "hw_address", type: "text" },
    { name: "client_id", type: "text" },
    { name: "hostname", type: "text" },
    { name: "next_server", type: "text" },
    { name: "description", type: "text" },
    // P2-14: the option block of a reservation (a reservation has no "collect automatically", so nothing here is locked)
    { name: "option_data.routers", type: "text" },
    { name: "option_data.domain_name_servers", type: "text" },
    { name: "option_data.domain_name", type: "text" },
    { name: "option_data.ntp_servers", type: "text" },
    { name: "option_data.domain_search", type: "text" },
    { name: "option_data.time_servers", type: "text" },
    { name: "option_data.classless_static_route", type: "text" },
    { name: "option_data.static_routes", type: "text" },
    { name: "option_data.tftp_server_name", type: "text", hint: "network.hint.bootField" },
    { name: "option_data.boot_file_name", type: "text", hint: "network.hint.bootField" },
    { name: "option", type: "multiselect", label: "network.field.ownOptions", hint: "network.hint.ownOptions" },
  ],
  dhcp_range: [
    { name: "interface", type: "select" },
    { name: "start_addr", type: "text" },
    { name: "end_addr", type: "text" },
    { name: "subnet_mask", type: "text" },
    { name: "lease_time", type: "text" },
    { name: "domain_type", type: "select" },
    { name: "domain", type: "text" },
    { name: "set_tag", type: "select", label: "network.field.setTag" },       // 1.46 S2
    { name: "nosync", type: "check" },
    { name: "description", type: "text" },
    // 1.46 V4 (Dnsmasq.xml 26.7.10, rules of Dnsmasq.php). `mode` (static) is valid for IPv4 ranges too. The IPv6 section appears when the start address holds a colon, like on
    // the firewall's own form; the RA parameters when an RA mode is chosen (the firewall writes them only then). UNCHECKED live until the live step of V4.
    { name: "mode", type: "multiselect", label: "network.field.rangeMode", hint: "network.hint.rangeMode" },
    { name: "constructor", type: "select", group: "ipv6", showIf: isV6, hint: "network.hint.rangeConstructor" },
    { name: "prefix_len", type: "text", group: "ipv6", showIf: isV6, hint: "network.hint.rangePrefixLen", pattern: /^[0-9]{0,2}$/, valid: prefixOk },
    { name: "ra_mode", type: "multiselect", group: "ra", showIf: isV6, hint: "network.hint.raMode", choiceAllowed: raModeAllowed },
    { name: "ra_priority", type: "select", group: "ra", showIf: hasRa },
    { name: "ra_mtu", type: "text", group: "ra", showIf: hasRa, hint: "network.hint.raMtu", pattern: /^[0-9]{0,5}$/, valid: (v) => inRange(v, RA_MTU) },
    { name: "ra_interval", type: "text", group: "ra", showIf: hasRa, hint: "network.hint.raInterval", pattern: /^[0-9]{0,4}$/, valid: intervalOk },
    { name: "ra_router_lifetime", type: "text", group: "ra", showIf: hasRa, hint: "network.hint.raLifetime", pattern: /^[0-9]{0,4}$/, valid: lifetimeOk },
  ],
  // P2-14: own DHCP options, network boot and tags. `tag` and `set_tag` are references to dnsmasq tags (a VLAN also has a `tag`: own label).
  kea_option: [
    { name: "code", type: "select" },
    { name: "encoding", type: "select" },
    { name: "data", type: "text", hint: "network.hint.keaOptionData" },
    { name: "force", type: "check" },
    { name: "match_code", type: "select" },
    { name: "match_encoding", type: "select" },
    { name: "match_data", type: "text" },
    { name: "description", type: "text", required: true },
  ],
  dnsmasq_option: [
    { name: "type", type: "select" },
    { name: "option", type: "select" },
    { name: "option6", type: "select" },
    { name: "interface", type: "select" },
    { name: "tag", type: "multiselect", label: "network.field.dhcpTag" },
    { name: "set_tag", type: "select", label: "network.field.setTag" },
    { name: "value", type: "text" },
    { name: "force", type: "check" },
    { name: "description", type: "text" },
  ],
  dnsmasq_boot: [
    { name: "interface", type: "select" },
    { name: "tag", type: "multiselect", label: "network.field.dhcpTag" },
    { name: "filename", type: "text", required: true },
    { name: "servername", type: "text" },
    { name: "address", type: "text" },
    { name: "description", type: "text" },
  ],
  dnsmasq_tag: [{ name: "tag", type: "text", label: "network.field.dhcpTagName", required: true }],
  // 1.46 V3a: the DHCP relay (DHCRelay.xml 26.7.10). The destination is added first; the relay then names it and an interface. IPv4 only (the server refuses IPv6 for now).
  dhcrelay_dest: [
    { name: "name", type: "text", required: true },
    { name: "server", type: "text", label: "network.field.relayServers", hint: "network.hint.relayServers", required: true },
  ],
  dhcrelay_relay: [
    { name: "enabled", type: "check" },
    { name: "interface", type: "select" },
    { name: "destination", type: "select", hint: "network.hint.relayDestination" },
    { name: "agent_info", type: "check", hint: "network.hint.relayAgentInfo" },
    { name: "circuit_id", type: "text", hint: "network.hint.relayCircuit", pattern: /^\S{0,255}$/ },
    { name: "remote_id", type: "text", hint: "network.hint.relayCircuit", pattern: /^\S{0,255}$/ },
    { name: "carp_depend_on", type: "select", hint: "network.hint.relayCarp" },
  ],
  // P2-15: the general settings of Kea, ONE object per firewall (no uuid, only "set"). The dotted names are the paths of the firewall's model.
  kea_settings: [
    { name: "general.enabled", type: "check" },
    { name: "general.interfaces", type: "multiselect", hint: "network.hint.keaInterfaces" },
    { name: "general.valid_lifetime", type: "text", pattern: /^[0-9]{1,10}$/ },
    { name: "general.fwrules", type: "check", hint: "network.hint.keaFwrules" },
    // 1.46 K5: the other fields of the general section and of the lease clean-up (KeaDhcpv4.xml 26.7.10). An empty number = Kea's own default.
    { name: "general.dhcp_socket_type", type: "select", hint: "network.hint.keaSocketType" },
    { name: "general.compatibility", type: "multiselect", hint: "network.hint.keaCompat" },
    { name: "general.decline_probation_period", type: "text", hint: "network.hint.keaDefaultEmpty", pattern: /^[0-9]{0,10}$/ },
    { name: "general.service_sockets_max_retries", type: "text", hint: "network.hint.keaDefaultEmpty", pattern: /^[0-9]{0,10}$/ },
    { name: "general.service_sockets_retry_wait_time", type: "text", hint: "network.hint.keaDefaultEmpty", pattern: /^[0-9]{0,10}$/ },
    { name: "lexpire.hold_reclaimed_time", type: "text", hint: "network.hint.keaDefaultEmpty", pattern: /^[0-9]{0,10}$/ },
    { name: "lexpire.reclaim_timer_wait_time", type: "text", hint: "network.hint.keaDefaultEmpty", pattern: /^([1-9][0-9]{0,9})?$/ },
    { name: "lexpire.flush_reclaimed_timer_wait_time", type: "text", hint: "network.hint.keaDefaultEmpty", pattern: /^[0-9]{0,10}$/ },
    { name: "lexpire.max_reclaim_time", type: "text", hint: "network.hint.keaDefaultEmpty", pattern: /^[0-9]{0,10}$/ },
    { name: "lexpire.max_reclaim_leases", type: "text", hint: "network.hint.keaDefaultEmpty", pattern: /^[0-9]{0,10}$/ },
    { name: "lexpire.unwarned_reclaim_cycles", type: "text", hint: "network.hint.keaDefaultEmpty", pattern: /^[0-9]{0,10}$/ },
    // 1.45 K1: the high availability of Kea (the peers are the kind kea_peer). An empty name = every node takes its own host name (right while Kea is in the OPNsense sync).
    { name: "ha.enabled", type: "check", hint: "network.hint.keaHaEnabled" },
    { name: "ha.this_server_name", type: "text", hint: "network.hint.keaHaName", pattern: /^[0-9a-zA-Z.:\-,_]{0,1024}$/ },
    { name: "ha.max_unacked_clients", type: "text", hint: "network.hint.keaHaUnacked", pattern: /^[0-9]{1,5}$/ },
  ],
  // 1.46 K5: the Kea Control Agent, ONE object per firewall. It has no password, so the server only accepts 127.0.0.1 (block kea_ctrl_agent_not_loopback). The
  // switch is also `general.enabled`: its label comes from `agentEnabled` (the name alone would read "Kea switched on").
  kea_ctrl_agent: [
    { name: "general.enabled", type: "check", label: "network.field.agentEnabled", hint: "network.hint.keaCtrlAgent" },
    { name: "general.http_host", type: "text", pattern: /^[0-9]{1,3}(\.[0-9]{1,3}){3}$/ },
    { name: "general.http_port", type: "text", pattern: /^[0-9]{1,5}$/ },
  ],
  // 1.46 V2a: the DDNS agent (KeaDdns.xml), ONE object per firewall. Like the Control Agent it has no password: the server only accepts 127.0.0.1 (block kea_ddns_not_loopback).
  kea_ddns: [
    { name: "general.enabled", type: "check", label: "network.field.ddnsEnabled", hint: "network.hint.keaDdnsAgent" },
    { name: "general.server_ip", type: "text", pattern: /^[0-9]{1,3}(\.[0-9]{1,3}){3}$/ },
    { name: "general.server_port", type: "text", pattern: /^[0-9]{1,5}$/ },
  ],
  // 1.46 V2a: the twelve DDNS fields of ONE Kea subnet (an edit only; KeaDhcpv4.xml 26.7.10). The TSIG secret is never filled in: `ddns_domain_key_secret_set` says whether one is stored.
  // "Remove the key" clears name, secret and algorithm together (the firewall wants all three or none).
  kea_subnet_ddns: [
    { name: "ddns_forward_zone", type: "text", hint: "network.hint.keaDdnsZone" },
    { name: "ddns_reverse_zone", type: "text" },
    { name: "ddns_qualifying_suffix", type: "text" },
    { name: "ddns_dns_server", type: "text", hint: "network.hint.keaDdnsServer" },
    { name: "ddns_dns_port", type: "text", pattern: /^[0-9]{1,5}$/ },
    { name: "ddns_domain_key_name", type: "text", hint: "network.hint.keaDdnsKeyName" },
    { name: "ddns_domain_key_secret", type: "password", hint: "network.hint.keaDdnsSecret", setFlag: "ddns_domain_key_secret_set" },
    { name: "ddns_domain_key_algorithm", type: "select" },
    { name: "ddns_remove_key", type: "check", virtual: true, removes: ["ddns_domain_key_name", "ddns_domain_key_secret", "ddns_domain_key_algorithm"], when: { field: "ddns_domain_key_secret_set", value: "1" } },
    { name: "ddns_override_no_update", type: "check" },
    { name: "ddns_override_client_update", type: "check" },
    { name: "ddns_update_on_renew", type: "check" },
    { name: "ddns_conflict_resolution_mode", type: "select" },
  ],
  // 1.45 K1: a peer of the Kea HA pair. Exactly two (one primary, one standby); name and URL are each unique; the URL needs a port of its own (not the one of the Control Agent).
  kea_peer: [
    { name: "name", type: "text", hint: "network.hint.keaPeerName", required: true },
    { name: "role", type: "select" },
    { name: "url", type: "text", hint: "network.hint.keaPeerUrl", required: true, pattern: /^https?:\/\/[^\s@]+$/ },
  ],
};
