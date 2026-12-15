// The DNS kinds of the network change dialog (1.44 Phase 2, P2-00): host overrides and forwarding servers of Unbound. Part 2 of 3, see core.ts.
import type { DnsKind, FieldDef } from "./core";

/** Unbound's own data (the same set as DNS_KINDS in network_kinds_dns.py): on a pair with an active config sync the sync carries it. */
export const DNS_KINDS: ReadonlySet<string> = new Set<DnsKind>([
  "dns_host", "dns_forward", "dns_dot", "dns_host_alias", "dns_acl", "dnsmasq_domain", "unbound_settings", "dnsmasq_settings", "dns_dnsbl",
]);

export const DNS_KIND_FIELDS: Record<DnsKind, FieldDef[]> = {
  dns_host: [
    { name: "enabled", type: "check" },
    { name: "hostname", type: "text" },
    { name: "domain", type: "text" },
    { name: "rr", type: "select" },
    { name: "server", type: "text", when: { field: "rr", value: ["A", "AAAA"] } },
    { name: "mx", type: "text", when: { field: "rr", value: "MX" } },
    { name: "mxprio", type: "text", when: { field: "rr", value: "MX" } },
    { name: "txtdata", type: "text", when: { field: "rr", value: "TXT" } },
    { name: "ttl", type: "text", hint: "network.hint.dnsTtl", pattern: /^[0-9]{1,10}$/ },
    { name: "addptr", type: "check" },
    { name: "description", type: "text" },
  ],
  // Plain forwards and DNS over TLS are two kinds: the kind decides the type, so there is no "type" field (F-DNS-1).
  dns_forward: [
    { name: "enabled", type: "check" },
    { name: "domain", type: "text" },
    { name: "server", type: "text" },
    { name: "port", type: "text" },
    { name: "forward_tcp_upstream", type: "check" },
    { name: "forward_first", type: "check" },
    { name: "description", type: "text" },
  ],
  dns_dot: [
    { name: "enabled", type: "check" },
    { name: "domain", type: "text" },
    { name: "server", type: "text" },
    { name: "port", type: "text" },
    { name: "verify", type: "text", hint: "network.hint.dnsVerify" },
    { name: "forward_tcp_upstream", type: "check" },
    { name: "forward_first", type: "check" },
    { name: "description", type: "text" },
  ],
  // P2-16: one more name for a host override; `host` is the override it points to (a choice the firewall offers).
  dns_host_alias: [
    { name: "enabled", type: "check" },
    { name: "host", type: "select" },
    { name: "hostname", type: "text" },
    { name: "domain", type: "text" },
    { name: "description", type: "text" },
  ],
  // P2-16: who may ask Unbound; `networks` is a comma separated list of networks.
  dns_acl: [
    { name: "enabled", type: "check" },
    { name: "name", type: "text" },
    { name: "action", type: "select" },
    { name: "networks", type: "text", hint: "network.hint.dnsAclNetworks" },
    { name: "description", type: "text" },
  ],
  // P2-18: a blocklist policy of Unbound. The list fields are comma separated text (the server refuses a line break and more than 200 entries per field).
  // `lists` holds URLs that can carry a token: the dialog reads them from the firewall for the person who edits, and no one else sees them.
  dns_dnsbl: [
    { name: "enabled", type: "check" },
    { name: "description", type: "text" },
    { name: "type", type: "text", hint: "network.hint.dnsblType" },
    { name: "lists", type: "text", hint: "network.hint.dnsblLists" },
    { name: "allowlists", type: "text", hint: "network.hint.dnsList" },
    { name: "blocklists", type: "text", hint: "network.hint.dnsList" },
    { name: "wildcards", type: "text", hint: "network.hint.dnsList" },
    { name: "source_nets", type: "text", hint: "network.hint.dnsblSourceNets" },
    { name: "address", type: "text", label: "network.field.dnsblAddress", hint: "network.hint.dnsblAddress" },
    { name: "nxdomain", type: "check" },
    { name: "cache_ttl", type: "text", hint: "network.hint.dnsDigits", pattern: /^[0-9]{1,9}$/ },
  ],
  dnsmasq_domain: [
    { name: "domain", type: "text" },
    { name: "ip", type: "text" },
    { name: "port", type: "text", hint: "network.hint.dnsDigits", pattern: /^[0-9]{1,5}$/ },
    { name: "srcip", type: "text" },
    { name: "descr", type: "text" },
  ],
  // P2-17: the settings of Unbound and dnsmasq. The core switches (service on/off, port, interfaces) are left out on purpose.
  unbound_settings: [
    { name: "general.dnssec", type: "check" },
    { name: "general.regdhcp", type: "check" },
    { name: "general.regdhcpstatic", type: "check" },
    { name: "general.regdhcpdomain", type: "text" },
    { name: "advanced.hideidentity", type: "check" },
    { name: "advanced.hideversion", type: "check" },
    { name: "advanced.prefetch", type: "check" },
    { name: "advanced.prefetchkey", type: "check" },
    { name: "advanced.dnssecstripped", type: "check" },
    { name: "advanced.privateaddress", type: "text", hint: "network.hint.dnsPrivateAddress" },
    { name: "advanced.privatedomain", type: "text", hint: "network.hint.dnsList" },
    { name: "advanced.insecuredomain", type: "text", hint: "network.hint.dnsList" },
    { name: "advanced.logqueries", type: "check" },
    { name: "advanced.logreplies", type: "check" },
    { name: "acls.default_action", type: "select" },
    { name: "forwarding.enabled", type: "check" },
  ],
  dnsmasq_settings: [
    { name: "domain_needed", type: "check" },
    { name: "no_private_reverse", type: "check" },
    { name: "strict_order", type: "check" },
    { name: "dnssec", type: "check" },
    { name: "regdhcp", type: "check" },
    { name: "regdhcpstatic", type: "check" },
    { name: "regdhcpdomain", type: "text" },
    { name: "dhcp.domain", type: "text" },
    { name: "dhcp.authoritative", type: "check" },
    { name: "dhcp.fqdn", type: "check" },
  ],
};
