import { describe, expect, it } from "vitest";
import { CORE_KIND_FIELDS, SETTINGS_KINDS } from "@/lib/networkKinds/core";
import { DHCP_KIND_FIELDS, raModeAllowed } from "@/lib/networkKinds/dhcp";
import { DNS_KIND_FIELDS } from "@/lib/networkKinds/dns";
import { DNS_KINDS, FOLDED_GROUPS, KIND_FIELDS } from "@/lib/networkKinds";
import { fieldLabelKey } from "@/lib/networkKinds";
import en from "@/lib/i18n/en.json";
import de from "@/lib/i18n/de.json";
import snapshot from "./networkKindsSnapshot.json";

// The table of kinds moved out of NetworkChangeModal.tsx into lib/networkKinds/{core,dns,dhcp}.ts (1.44 Phase 2, P2-00) without a change:
// the snapshot is the old table, written out of the modal before the move (patterns as their source text). A later package that changes a form
// on purpose updates the snapshot in its own commit and says why.
const plain = (table: Record<string, { name: string; pattern?: RegExp }[]>) =>
  JSON.parse(JSON.stringify(Object.fromEntries(Object.entries(table).map(([kind, fields]) => [kind, fields.map((f) => ({ ...f, pattern: f.pattern?.source }))]))));

describe("the table of kinds of the change dialog", () => {
  it("is exactly the table the dialog had before the split, field by field and in the same order", () => {
    expect(plain(KIND_FIELDS)).toEqual(snapshot);
  });

  it("has one entry for each of the three parts and no kind twice", () => {
    const parts = [Object.keys(CORE_KIND_FIELDS), Object.keys(DNS_KIND_FIELDS), Object.keys(DHCP_KIND_FIELDS)];
    expect(parts.flat().length).toBe(new Set(parts.flat()).size);
    expect(new Set(parts.flat())).toEqual(new Set(Object.keys(KIND_FIELDS)));
    expect(Object.keys(DNS_KIND_FIELDS).sort()).toEqual([
      "dns_acl", "dns_dnsbl", "dns_dot", "dns_forward", "dns_host", "dns_host_alias", "dnsmasq_domain", "dnsmasq_settings", "unbound_settings",
    ]);
    expect(Object.keys(DHCP_KIND_FIELDS).sort()).toEqual([
      "dhcp_host", "dhcp_range", "dhcrelay_dest", "dhcrelay_relay", "dnsmasq_boot", "dnsmasq_option", "dnsmasq_tag", "kea_ctrl_agent", "kea_ddns", "kea_option", "kea_peer", "kea_reservation", "kea_settings", "kea_subnet", "kea_subnet_ddns",
    ]);
  });

  it("names the DNS kinds as the server does (DNS_KINDS of network_kinds_dns.py)", () => {
    expect([...DNS_KINDS].sort()).toEqual(Object.keys(DNS_KIND_FIELDS).sort());
  });

  it("offers none of the core switches of the resolvers in the settings forms (P2-16/P2-17: the highest risk of a DNS outage)", () => {
    const unbound = DNS_KIND_FIELDS.unbound_settings.map((f) => f.name);
    const dnsmasq = DNS_KIND_FIELDS.dnsmasq_settings.map((f) => f.name);
    for (const core of ["enabled", "port", "active_interface", "outgoing_interface", "general.enabled", "general.port", "general.active_interface"]) expect(unbound).not.toContain(core);
    for (const core of ["enable", "port", "dns_port", "interface", "dhcp.no_interface", "dhcp.interface"]) expect(dnsmasq).not.toContain(core);
    // 1.46 S1/S2: 56 of the 60 Unbound fields and 32 of the 37 dnsmasq fields; the four and the five core switches are the rest (package S3)
    expect(unbound).toHaveLength(56);
    expect(dnsmasq).toHaveLength(32);
  });

  it("groups every field of the two settings forms (General / Advanced, and DHCP for dnsmasq) and leaves the other forms flat", () => {
    const count = (kind: "unbound_settings" | "dnsmasq_settings", group: string) => DNS_KIND_FIELDS[kind].filter((f) => f.group === group).length;
    expect([count("unbound_settings", "general"), count("unbound_settings", "advanced"), count("unbound_settings", "dhcp")]).toEqual([17, 39, 0]);
    expect([count("dnsmasq_settings", "general"), count("dnsmasq_settings", "advanced"), count("dnsmasq_settings", "dhcp")]).toEqual([12, 8, 12]);
    for (const [kind, fields] of Object.entries(KIND_FIELDS)) {
      if (kind === "unbound_settings" || kind === "dnsmasq_settings") continue;
      // 1.46 V4: a DHCP range lists its plain fields first and has an IPv6 and an RA section; every other form stays flat
      expect(fields.filter((f) => f.group).map((f) => f.group), kind).toEqual(kind === "dhcp_range" ? ["ipv6", "ipv6", "ra", "ra", "ra", "ra", "ra"] : []);
    }
    expect([...FOLDED_GROUPS]).toEqual(["advanced"]);
    // the dotted paths of Unbound say which section they are in: the group is that section (acls and forwarding sit under General)
    for (const f of DNS_KIND_FIELDS.unbound_settings) expect(f.group, f.name).toBe(f.name.startsWith("advanced.") ? "advanced" : "general");
    for (const f of DNS_KIND_FIELDS.dnsmasq_settings.filter((f) => f.name.startsWith("dhcp."))) expect(f.group, f.name).toBe("dhcp");
  });

  it("checks the numbers of the new settings the way the server does (digits only, the lower bounds Unbound needs)", () => {
    const pattern = (kind: "unbound_settings" | "dnsmasq_settings", name: string) => DNS_KIND_FIELDS[kind].find((f) => f.name === name)!.pattern!;
    const cases: ["unbound_settings" | "dnsmasq_settings", string, string[], string[]][] = [
      ["unbound_settings", "advanced.cacheminttl", ["0", "3600", "2147483647"], ["-1", "01", "1.5", "1e3", "abc", "12345678901"]],
      ["unbound_settings", "advanced.cachemaxttl", ["1", "86400"], ["0", "-1", "01"]],
      ["unbound_settings", "advanced.outgoingrange", ["1", "4096", "65535"], ["0", "65536", "-1", "070"]],
      ["unbound_settings", "advanced.numqueriesperthread", ["1", "512", "1000000"], ["0", "1000001"]],
      ["unbound_settings", "advanced.incomingnumtcp", ["0", "10", "65535"], ["65536", "-1"]],
      ["unbound_settings", "advanced.infracachenumhosts", ["1", "10000", "10000000"], ["0", "10000001"]],
      ["unbound_settings", "advanced.msgcachesize", ["1024", "4m", "50M", "2g", "512k"], ["0", "4 m", "m", "-1", "4mb", "04m", "1.5m"]],
      ["dnsmasq_settings", "cache_size", ["0", "150", "10000000"], ["-1", "10000001", "1e3"]],
      ["dnsmasq_settings", "dns_forward_max", ["1", "150"], ["0", "-1"]],
      ["dnsmasq_settings", "dhcp.lease_max", ["1", "1000"], ["0", "-1"]],
      ["dnsmasq_settings", "dhcp.reply_delay", ["0", "5", "60"], ["61", "-1", "x"]],
    ];
    for (const [kind, name, good, bad] of cases) {
      for (const v of good) expect(pattern(kind, name).test(v), `${name} ${v}`).toBe(true);
      for (const v of bad) expect(pattern(kind, name).test(v), `${name} ${v}`).toBe(false);
    }
  });

  it("offers the new fields of the dnsmasq objects (1.46 S2): CNAMEs, aliases, tag and comment of a host, the alias of a domain override, tag and sync switch of a range", () => {
    expect(DHCP_KIND_FIELDS.dhcp_host.map((f) => f.name)).toEqual(expect.arrayContaining(["cnames", "aliases", "set_tag", "comments"]));
    expect(DHCP_KIND_FIELDS.dhcp_range.map((f) => f.name)).toEqual(expect.arrayContaining(["set_tag", "nosync"]));
    expect(DNS_KIND_FIELDS.dnsmasq_domain.find((f) => f.name === "ipset")?.type).toBe("select");
    expect(DHCP_KIND_FIELDS.dhcp_host.find((f) => f.name === "set_tag")?.label).toBe("network.field.setTag");
  });

  it("offers the blocklist policy as plain text lists and keeps the secret URLs a text field of their own (P2-18)", () => {
    const fields = DNS_KIND_FIELDS.dns_dnsbl;
    expect(fields.map((f) => f.name)).toEqual(["enabled", "description", "type", "lists", "allowlists", "blocklists", "wildcards", "source_nets", "address", "nxdomain", "cache_ttl"]);
    for (const name of ["lists", "allowlists", "blocklists", "wildcards", "source_nets", "type"]) expect(fields.find((f) => f.name === name)?.type).toBe("text");
    // only digits for the cache time, the same limit as the server (nine digits)
    const ttl = fields.find((f) => f.name === "cache_ttl")?.pattern;
    expect(ttl?.test("3600")).toBe(true);
    expect(ttl?.test("1234567890")).toBe(false);
    expect(ttl?.test("1e3")).toBe(false);
  });

  it("names the settings objects as the server does (SINGLETON_KINDS of the backend)", () => {
    expect([...SETTINGS_KINDS].sort()).toEqual(["dnsmasq_settings", "kea_ctrl_agent", "kea_ddns", "kea_settings", "unbound_settings"]);
  });

  it("keeps the Kea fields the firewall overwrites locked while it collects the options", () => {
    const locked = DHCP_KIND_FIELDS.kea_subnet.filter((f) => f.lockedBy).map((f) => f.name);
    expect(locked).toEqual(["option_data.routers", "option_data.domain_name_servers", "option_data.ntp_servers"]);
    expect(DHCP_KIND_FIELDS.kea_subnet.find((f) => f.name === "option_data.domain_name")?.lockedBy).toBeUndefined();
  });

  it("offers the tags and own options as lists to pick from, and names the tag of a DHCP option differently from the tag of a VLAN", () => {
    const multi = Object.entries(DHCP_KIND_FIELDS).flatMap(([kind, fields]) => fields.filter((f) => f.type === "multiselect").map((f) => `${kind}.${f.name}`));
    expect(multi.sort()).toEqual(["dhcp_range.mode", "dhcp_range.ra_mode", "dnsmasq_boot.tag", "dnsmasq_option.tag", "kea_reservation.option", "kea_settings.general.compatibility", "kea_settings.general.interfaces", "kea_subnet.option"]);
    expect(DHCP_KIND_FIELDS.dnsmasq_tag.find((f) => f.name === "tag")?.label).toBe("network.field.dhcpTagName");
    expect(KIND_FIELDS.vlan.find((f) => f.name === "tag")?.label).toBeUndefined();
  });

  // RV35: the route preview called its network field "Address / prefix (e.g. 192.168.1.50/24)", the text of the virtual IP
  it("names the network field of a route Network, and leaves the virtual IP and the other kinds with the address text", () => {
    expect(fieldLabelKey("route", "network")).toBe("network.field.routeNetwork");
    expect(en.network.field.routeNetwork).toMatch(/^Network /);
    expect(de.network.field.routeNetwork).toMatch(/^Netz /);
    expect(fieldLabelKey("vip", "network")).toBe("network.field.network");
    expect(en.network.field.network).toMatch(/^Address \/ prefix/);
  });

  it("names the settings of Kea with the dotted paths of the firewall's model (the four general ones and, since 1.45, the three of the high availability), and the kind as the one object per firewall that it is", () => {
    expect(DHCP_KIND_FIELDS.kea_settings.map((f) => f.name)).toEqual(["general.enabled", "general.interfaces", "general.valid_lifetime", "general.fwrules",
      "general.dhcp_socket_type", "general.compatibility", "general.decline_probation_period", "general.service_sockets_max_retries", "general.service_sockets_retry_wait_time",
      "lexpire.hold_reclaimed_time", "lexpire.reclaim_timer_wait_time", "lexpire.flush_reclaimed_timer_wait_time", "lexpire.max_reclaim_time", "lexpire.max_reclaim_leases",
      "lexpire.unwarned_reclaim_cycles", "ha.enabled", "ha.this_server_name", "ha.max_unacked_clients"]);
    expect(SETTINGS_KINDS.has("kea_settings")).toBe(true);
    const lifetime = DHCP_KIND_FIELDS.kea_settings.find((f) => f.name === "general.valid_lifetime")!;
    expect(lifetime.pattern?.test("7200")).toBe(true);
    for (const bad of ["", "abc", "-5", "1.5", "12345678901"]) expect(lifetime.pattern?.test(bad), bad).toBe(false);
  });

  it("offers a Kea HA peer as name, role and URL, the URL as http(s) without user info, and the server name only with the characters the model allows (1.45 K1)", () => {
    expect(DHCP_KIND_FIELDS.kea_peer.map((f) => f.name)).toEqual(["name", "role", "url"]);
    const url = DHCP_KIND_FIELDS.kea_peer.find((f) => f.name === "url")!.pattern!;
    expect(url.test("http://192.0.2.2:8001/")).toBe(true);
    expect(url.test("https://fw-b.example.test:8001/")).toBe(true);
    for (const bad of ["192.0.2.2:8001", "ftp://192.0.2.2/", "http://user:pw@192.0.2.2/", "http://192.0.2.2 /x"]) expect(url.test(bad), bad).toBe(false);
    const name = DHCP_KIND_FIELDS.kea_settings.find((f) => f.name === "ha.this_server_name")!.pattern!;
    expect(name.test("fw-a.example.test")).toBe(true);
    for (const bad of ["fw a", 'fw"a', "fw/a"]) expect(name.test(bad), bad).toBe(false);
    const unacked = DHCP_KIND_FIELDS.kea_settings.find((f) => f.name === "ha.max_unacked_clients")!.pattern!;
    expect(unacked.test("2")).toBe(true);
    expect(unacked.test("-1")).toBe(false);
  });

  it("offers the eleven Kea settings of 1.46 K5 with the limits of the model: whole numbers (the pause between clean-up runs at least 1), empty = Kea's default", () => {
    const get = (name: string) => DHCP_KIND_FIELDS.kea_settings.find((f) => f.name === name)!;
    for (const name of ["general.decline_probation_period", "general.service_sockets_max_retries", "general.service_sockets_retry_wait_time", "lexpire.hold_reclaimed_time",
      "lexpire.flush_reclaimed_timer_wait_time", "lexpire.max_reclaim_time", "lexpire.max_reclaim_leases", "lexpire.unwarned_reclaim_cycles"]) {
      const pattern = get(name).pattern!;
      for (const good of ["", "0", "600", "4294967295"]) expect(pattern.test(good), `${name} ${good}`).toBe(true);
      for (const bad of ["-1", "1.5", "abc", "12345678901"]) expect(pattern.test(bad), `${name} ${bad}`).toBe(false);
    }
    const timer = get("lexpire.reclaim_timer_wait_time").pattern!;
    expect(timer.test("")).toBe(true);
    expect(timer.test("1")).toBe(true);
    expect(timer.test("0")).toBe(false);          // the model says minimum 1
    expect(get("general.dhcp_socket_type").type).toBe("select");
    expect(get("general.compatibility").type).toBe("multiselect");
  });

  it("offers the Control Agent as its own settings object whose switch is labelled as the agent's, and only an IPv4 address and a port (1.46 K5)", () => {
    const fields = DHCP_KIND_FIELDS.kea_ctrl_agent;
    expect(fields.map((f) => f.name)).toEqual(["general.enabled", "general.http_host", "general.http_port"]);
    expect(SETTINGS_KINDS.has("kea_ctrl_agent")).toBe(true);
    expect(fields[0].label).toBe("network.field.agentEnabled");
    const host = fields[1].pattern!;
    expect(host.test("127.0.0.1")).toBe(true);
    for (const bad of ["", "localhost", "::1", "127.0.0", "127.0.0.1 "]) expect(host.test(bad), bad).toBe(false);
    const port = fields[2].pattern!;
    expect(port.test("8000")).toBe(true);
    for (const bad of ["", "80000x", "-1", "123456"]) expect(port.test(bad), bad).toBe(false);
  });

  it("offers the DDNS agent as a settings object with an IPv4 address and a port, the switch labelled as the agent's (1.46 V2a)", () => {
    const fields = DHCP_KIND_FIELDS.kea_ddns;
    expect(fields.map((f) => f.name)).toEqual(["general.enabled", "general.server_ip", "general.server_port"]);
    expect(SETTINGS_KINDS.has("kea_ddns")).toBe(true);
    expect(fields[0].label).toBe("network.field.ddnsEnabled");
    expect(fields[1].pattern!.test("127.0.0.1")).toBe(true);
    for (const bad of ["", "localhost", "::1", "127.0.0", "127.0.0.1 "]) expect(fields[1].pattern!.test(bad), bad).toBe(false);
    for (const bad of ["", "80000x", "-1", "123456"]) expect(fields[2].pattern!.test(bad), bad).toBe(false);
  });

  it("offers the twelve DDNS fields of a subnet, the secret as a password that is never filled in and a switch that removes the whole key (1.46 V2a)", () => {
    const fields = DHCP_KIND_FIELDS.kea_subnet_ddns;
    const real = fields.filter((f) => !f.virtual).map((f) => f.name);
    expect(real).toHaveLength(12);
    expect(real.every((n) => n.startsWith("ddns_"))).toBe(true);
    expect(SETTINGS_KINDS.has("kea_subnet_ddns")).toBe(false);
    const secret = fields.find((f) => f.name === "ddns_domain_key_secret")!;
    expect(secret.type).toBe("password");
    expect(secret.setFlag).toBe("ddns_domain_key_secret_set");
    expect(fields.filter((f) => f.type === "password").map((f) => f.name)).toEqual(["ddns_domain_key_secret"]);
    const remove = fields.find((f) => f.virtual)!;
    expect(remove.removes).toEqual(["ddns_domain_key_name", "ddns_domain_key_secret", "ddns_domain_key_algorithm"]);
    expect(remove.when).toEqual({ field: "ddns_domain_key_secret_set", value: "1" });
    expect(fields.filter((f) => f.virtual)).toHaveLength(1);
    for (const name of remove.removes!) expect(fields.some((f) => f.name === name)).toBe(true);
    expect(fields.find((f) => f.name === "ddns_domain_key_algorithm")!.type).toBe("select");
    expect(fields.find((f) => f.name === "ddns_conflict_resolution_mode")!.type).toBe("select");
    // no other kind has a field that is only a switch of the dialog or a flag of a password
    for (const [kind, list] of Object.entries(KIND_FIELDS)) if (kind !== "kea_subnet_ddns") expect(list.filter((f) => f.virtual || f.setFlag), kind).toEqual([]);
  });

  it("offers the new Kea subnet fields of 1.46 K6: the interface and the match as choices of the firewall, the allocator, option 108 as digits and DNR without quotes", () => {
    const get = (name: string) => DHCP_KIND_FIELDS.kea_subnet.find((f) => f.name === name)!;
    for (const name of ["interface", "match_code", "match_encoding", "allocator"]) expect(get(name).type, name).toBe("select");
    expect(get("match_data").type).toBe("text");
    const v6 = get("option_data.v6_only_preferred").pattern!;
    expect(v6.test("300")).toBe(true);
    for (const bad of ["", "-1", "1.5", "3e2"]) expect(v6.test(bad), bad).toBe(false);
    const dnr = get("option_data.v4_dnr").pattern!;
    expect(dnr.test("100, dns.example.test., 192.0.2.53")).toBe(true);
    for (const bad of ['a"b', "a\nb"]) expect(dnr.test(bad), bad).toBe(false);
  });

  it("gives every field a name, a known type and no duplicate inside a kind", () => {
    for (const [kind, fields] of Object.entries(KIND_FIELDS)) {
      const names = fields.map((f) => f.name);
      expect(new Set(names).size, kind).toBe(names.length);
      for (const f of fields) expect(["text", "select", "check", "password", "multiselect"], `${kind}.${f.name}`).toContain(f.type);
    }
  });

  it("offers all 18 fields of a dnsmasq range (1.46 V4): the IPv6 section shows with a colon in the start address, the RA parameters with an RA mode", () => {
    const fields = DHCP_KIND_FIELDS.dhcp_range;
    expect(fields.map((f) => f.name)).toEqual(["interface", "start_addr", "end_addr", "subnet_mask", "lease_time", "domain_type", "domain", "set_tag", "nosync", "description",
      "mode", "constructor", "prefix_len", "ra_mode", "ra_priority", "ra_mtu", "ra_interval", "ra_router_lifetime"]);
    const get = (name: string) => fields.find((f) => f.name === name)!;
    const v4 = { start_addr: "192.0.2.10", ra_mode: "slaac" };
    const v6 = { start_addr: "::1000", ra_mode: "" };
    const v6ra = { start_addr: "2001:db8::10", ra_mode: "slaac" };
    for (const name of ["constructor", "prefix_len", "ra_mode"]) {
      expect(get(name).showIf!(v4), name).toBe(false);
      expect(get(name).showIf!(v6), name).toBe(true);
    }
    for (const name of ["ra_priority", "ra_mtu", "ra_interval", "ra_router_lifetime"]) {
      expect([get(name).showIf!(v4), get(name).showIf!(v6), get(name).showIf!(v6ra)], name).toEqual([false, false, true]);
    }
    expect(get("mode").showIf).toBeUndefined();      // static is valid for IPv4 ranges too
    expect(get("constructor").type).toBe("select");
    expect(get("ra_mode").type).toBe("multiselect");
  });

  it("combines the RA modes the way the firewall allows: three of them in pairs or all, every other mode only alone", () => {
    expect(raModeAllowed([], "off-link")).toBe(true);
    expect(raModeAllowed(["slaac"], "ra-names")).toBe(true);
    expect(raModeAllowed(["slaac", "ra-names"], "ra-stateless")).toBe(true);
    expect(raModeAllowed(["ra-names", "ra-stateless"], "slaac")).toBe(true);
    for (const alone of ["ra-only", "ra-advrouter", "off-link"]) {
      expect(raModeAllowed(["slaac"], alone), alone).toBe(false);
      expect(raModeAllowed([alone], "slaac"), alone).toBe(false);
      expect(raModeAllowed([alone], "ra-names"), alone).toBe(false);
    }
  });

  it("checks the RA numbers with the bounds of the server (RFC 8200 MTU, RFC 4861 interval and lifetime) and the relations between them", () => {
    const get = (name: string) => DHCP_KIND_FIELDS.dhcp_range.find((f) => f.name === name)!;
    const ok = (name: string, value: string, values: Record<string, string> = {}) => (get(name).pattern?.test(value) ?? true) && (get(name).valid?.(value, values) ?? true);
    for (const v of ["1280", "1500", "65535"]) expect(ok("ra_mtu", v), v).toBe(true);
    for (const v of ["1279", "65536", "0", "01500", "1500.5", "-1"]) expect(ok("ra_mtu", v), v).toBe(false);
    for (const v of ["4", "10", "600", "1200"]) expect(ok("ra_interval", v), v).toBe(true);
    for (const v of ["3", "0", "1801", "010"]) expect(ok("ra_interval", v), v).toBe(false);
    expect(ok("ra_interval", "1800", {})).toBe(false);      // the default lifetime 1200 would be below it
    expect(ok("ra_interval", "1800", { ra_router_lifetime: "0" })).toBe(true);
    expect(ok("ra_interval", "600", { ra_router_lifetime: "300" })).toBe(false);
    expect(ok("ra_interval", "300", { ra_router_lifetime: "300" })).toBe(true);
    for (const v of ["0", "30", "9000"]) expect(ok("ra_router_lifetime", v, { ra_interval: "10" }), v).toBe(true);
    for (const v of ["9001", "00", "-1", "5"]) expect(ok("ra_router_lifetime", v, { ra_interval: "10" }), v).toBe(false);
    expect(ok("ra_router_lifetime", "30", {})).toBe(false);      // below the default interval 60
    expect(ok("ra_router_lifetime", "0", { ra_interval: "1800" })).toBe(true);
    for (const v of ["1", "64"]) expect(ok("prefix_len", v, { ra_mode: "" }), v).toBe(true);
    for (const v of ["0", "65", "6x"]) expect(ok("prefix_len", v, { ra_mode: "" }), v).toBe(false);
    expect(ok("prefix_len", "56", { ra_mode: "slaac" })).toBe(false);      // with an RA mode only 64
    expect(ok("prefix_len", "64", { ra_mode: "slaac" })).toBe(true);
  });
});


// P12 N12: the checkbox of a field has its text under `<label>Hint`, but the title of the field is `<label>` itself: a field without it showed its raw key.
describe("every field of every form has a title in both languages", () => {
  const lookup = (tree: unknown, key: string): unknown => key.split(".").reduce<unknown>((node, part) => (node && typeof node === "object" ? (node as Record<string, unknown>)[part] : undefined), tree);
  const fields = Object.entries(KIND_FIELDS).flatMap(([kind, list]) => list.map((f) => ({ kind, name: f.name, key: fieldLabelKey(kind as keyof typeof KIND_FIELDS, f.name) })));

  it("finds a title text for each field (dotted names are nested keys)", () => {
    const missing = fields.filter(({ key }) => typeof lookup(en, key) !== "string" || typeof lookup(de, key) !== "string").map(({ kind, name, key }) => `${kind}.${name} -> ${key}`);
    expect(missing).toEqual([]);
  });

  it("has the title the review found missing", () => {
    expect(lookup(en, "network.field.nxdomain")).toBeTruthy();
    expect(lookup(de, "network.field.nxdomain")).toBeTruthy();
  });
});

// The sentence next to a checkbox is `network.field.<name>Hint` (NetworkChangeModal), a missing key showed the raw key on screen (relay form, 1.46 live video).
describe("every checkbox field has its sentence in both languages", () => {
  const lookup = (tree: unknown, key: string): unknown => key.split(".").reduce<unknown>((node, part) => (node && typeof node === "object" ? (node as Record<string, unknown>)[part] : undefined), tree);
  it("finds network.field.<name>Hint for each check field", () => {
    const missing = Object.entries(KIND_FIELDS).flatMap(([kind, list]) => list.filter((f) => f.type === "check" && f.name !== "enabled" && !f.label).map((f) => ({ kind, key: `network.field.${f.name}Hint` })))
      .filter(({ key }) => typeof lookup(en, key) !== "string" || typeof lookup(de, key) !== "string").map(({ kind, key }) => `${kind} -> ${key}`);
    expect(missing).toEqual([]);
  });
});
