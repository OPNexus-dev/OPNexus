// The DHCP kinds of the network change dialog (1.44 Phase 2, P2-00): dnsmasq hosts and ranges, Kea subnets and reservations. Part 3 of 3, see core.ts.
import type { DhcpKind, FieldDef } from "./core";

/** "Collect options automatically" (Kea): while it is on, the firewall overwrites routers, DNS servers and NTP servers, so those fields are locked. */
const AUTOCOLLECT = { field: "option_data_autocollect", value: "1" };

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
    { name: "description", type: "text" },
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
    { name: "description", type: "text" },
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
    { name: "filename", type: "text" },
    { name: "servername", type: "text" },
    { name: "address", type: "text" },
    { name: "description", type: "text" },
  ],
  dnsmasq_tag: [{ name: "tag", type: "text", label: "network.field.dhcpTagName" }],
  // P2-15: the general settings of Kea, ONE object per firewall (no uuid, only "set"). The dotted names are the paths of the firewall's model.
  kea_settings: [
    { name: "general.enabled", type: "check" },
    { name: "general.interfaces", type: "multiselect", hint: "network.hint.keaInterfaces" },
    { name: "general.valid_lifetime", type: "text", pattern: /^[0-9]{1,10}$/ },
    { name: "general.fwrules", type: "check", hint: "network.hint.keaFwrules" },
    // 1.45 K1: the high availability of Kea (the peers are the kind kea_peer). An empty name = every node takes its own host name (right while Kea is in the OPNsense sync).
    { name: "ha.enabled", type: "check", hint: "network.hint.keaHaEnabled" },
    { name: "ha.this_server_name", type: "text", hint: "network.hint.keaHaName", pattern: /^[0-9a-zA-Z.:\-,_]{0,1024}$/ },
    { name: "ha.max_unacked_clients", type: "text", hint: "network.hint.keaHaUnacked", pattern: /^[0-9]{1,5}$/ },
  ],
  // 1.45 K1: a peer of the Kea HA pair. Exactly two (one primary, one standby); name and URL are each unique; the URL needs a port of its own (not the one of the Control Agent).
  kea_peer: [
    { name: "name", type: "text", hint: "network.hint.keaPeerName" },
    { name: "role", type: "select" },
    { name: "url", type: "text", hint: "network.hint.keaPeerUrl", pattern: /^https?:\/\/[^\s@]+$/ },
  ],
};
