import { describe, expect, it } from "vitest";
import { CORE_KIND_FIELDS, SETTINGS_KINDS } from "@/lib/networkKinds/core";
import { DHCP_KIND_FIELDS } from "@/lib/networkKinds/dhcp";
import { DNS_KIND_FIELDS } from "@/lib/networkKinds/dns";
import { DNS_KINDS, KIND_FIELDS } from "@/lib/networkKinds";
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
      "dhcp_host", "dhcp_range", "dnsmasq_boot", "dnsmasq_option", "dnsmasq_tag", "kea_option", "kea_peer", "kea_reservation", "kea_settings", "kea_subnet",
    ]);
  });

  it("names the DNS kinds as the server does (DNS_KINDS of network_kinds_dns.py)", () => {
    expect([...DNS_KINDS].sort()).toEqual(Object.keys(DNS_KIND_FIELDS).sort());
  });

  it("offers none of the core switches of the resolvers in the settings forms (P2-16/P2-17: the highest risk of a DNS outage)", () => {
    const unbound = DNS_KIND_FIELDS.unbound_settings.map((f) => f.name);
    const dnsmasq = DNS_KIND_FIELDS.dnsmasq_settings.map((f) => f.name);
    for (const core of ["enabled", "port", "active_interface", "outgoing_interface", "general.enabled", "general.port", "general.active_interface"]) expect(unbound).not.toContain(core);
    for (const core of ["enable", "port", "dns_port", "interface"]) expect(dnsmasq).not.toContain(core);
    expect(unbound).toHaveLength(16);
    expect(dnsmasq).toHaveLength(10);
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
    expect([...SETTINGS_KINDS].sort()).toEqual(["dnsmasq_settings", "kea_settings", "unbound_settings"]);
  });

  it("keeps the Kea fields the firewall overwrites locked while it collects the options", () => {
    const locked = DHCP_KIND_FIELDS.kea_subnet.filter((f) => f.lockedBy).map((f) => f.name);
    expect(locked).toEqual(["option_data.routers", "option_data.domain_name_servers", "option_data.ntp_servers"]);
    expect(DHCP_KIND_FIELDS.kea_subnet.find((f) => f.name === "option_data.domain_name")?.lockedBy).toBeUndefined();
  });

  it("offers the tags and own options as lists to pick from, and names the tag of a DHCP option differently from the tag of a VLAN", () => {
    const multi = Object.entries(DHCP_KIND_FIELDS).flatMap(([kind, fields]) => fields.filter((f) => f.type === "multiselect").map((f) => `${kind}.${f.name}`));
    expect(multi.sort()).toEqual(["dnsmasq_boot.tag", "dnsmasq_option.tag", "kea_reservation.option", "kea_settings.general.interfaces", "kea_subnet.option"]);
    expect(DHCP_KIND_FIELDS.dnsmasq_tag.find((f) => f.name === "tag")?.label).toBe("network.field.dhcpTagName");
    expect(KIND_FIELDS.vlan.find((f) => f.name === "tag")?.label).toBeUndefined();
  });

  it("names the settings of Kea with the dotted paths of the firewall's model (the four general ones and, since 1.45, the three of the high availability), and the kind as the one object per firewall that it is", () => {
    expect(DHCP_KIND_FIELDS.kea_settings.map((f) => f.name)).toEqual(["general.enabled", "general.interfaces", "general.valid_lifetime", "general.fwrules",
      "ha.enabled", "ha.this_server_name", "ha.max_unacked_clients"]);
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

  it("gives every field a name, a known type and no duplicate inside a kind", () => {
    for (const [kind, fields] of Object.entries(KIND_FIELDS)) {
      const names = fields.map((f) => f.name);
      expect(new Set(names).size, kind).toBe(names.length);
      for (const f of fields) expect(["text", "select", "check", "password", "multiselect"], `${kind}.${f.name}`).toContain(f.type);
    }
  });
});
