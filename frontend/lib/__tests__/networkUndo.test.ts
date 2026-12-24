import { describe, expect, it } from "vitest";
import type { NetworkKind } from "@/lib/api";
import { inverseChange, UNDO_KINDS } from "@/lib/networkUndo";

const row = (field: string, before: string | null, after: string | null) => ({ field, before, after });

describe("inverseChange (plan 1.44 WP-18)", () => {
  it("add: deletes exactly the object that was created, by the uuid the firewall answered", () => {
    expect(inverseChange("dhcp_host", "add", null, "new-uuid", [row("ip", null, "192.0.2.5")])).toEqual({
      kind: "dhcp_host", action: "del", uuid: "new-uuid", fields: {},
    });
  });

  it("add: without the uuid of the result there is nothing to take back", () => {
    expect(inverseChange("dhcp_host", "add", null, null, [row("ip", null, "192.0.2.5")])).toBeNull();
    expect(inverseChange("dhcp_host", "add", null, undefined, [])).toBeNull();
    expect(inverseChange("dhcp_host", "add", null, "", [])).toBeNull();
  });

  it("set: sets the changed fields back to what they held before, and only those", () => {
    const change = inverseChange("dns_host", "set", "u1", "u1", [row("server", "192.0.2.5", "192.0.2.6"), row("description", "nas", "storage")]);
    expect(change).toEqual({ kind: "dns_host", action: "set", uuid: "u1", fields: { server: "192.0.2.5", description: "nas" } });
  });

  it("set: a field that had no value is cleared (empty text), not left alone", () => {
    expect(inverseChange("kea_reservation", "set", "u1", null, [row("hostname", null, "printer")])?.fields).toEqual({ hostname: "" });
  });

  it("set: without a changed field or without the object there is nothing to take back", () => {
    expect(inverseChange("dns_host", "set", "u1", null, [])).toBeNull();
    expect(inverseChange("dns_host", "set", "u1", null, [row("server", "a", "a")])).toBeNull();
    expect(inverseChange("dns_host", "set", null, null, [row("server", "a", "b")])).toBeNull();
  });

  it("never offers a counter-change for the DDNS fields of a subnet: the preview shows the TSIG secret only as (gesetzt), so a take-back would write that text as the secret (1.46 V2a)", () => {
    const changes = [row("ddns_domain_key_secret", "(gesetzt)", "(gesetzt)"), row("ddns_domain_key_name", "old", "new")];
    expect(UNDO_KINDS.has("kea_subnet_ddns")).toBe(false);
    for (const action of ["set", "add", "del"] as const) expect(inverseChange("kea_subnet_ddns", action, "s1", "s1", changes), action).toBeNull();
  });

  it("set of a settings object (no uuid): sets the old values back on the one object", () => {
    const change = inverseChange("unbound_settings", "set", null, null, [row("general.dnssec", "0", "1"), row("advanced.prefetch", "1", "1")]);
    expect(change).toEqual({ kind: "unbound_settings", action: "set", fields: { "general.dnssec": "0" } });
    expect(change).not.toHaveProperty("uuid");
    expect(inverseChange("dnsmasq_settings", "set", undefined, null, [row("strict_order", "1", "0")])?.fields).toEqual({ strict_order: "1" });
  });

  it("add and del of the new DNS kinds can be taken back, a settings object is never added or deleted", () => {
    expect(inverseChange("dns_host_alias", "add", null, "a1", [])).toEqual({ kind: "dns_host_alias", action: "del", uuid: "a1", fields: {} });
    expect(inverseChange("dns_acl", "del", "c1", null, [row("name", "lan", null), row("action", "allow", null)])?.fields).toEqual({ name: "lan", action: "allow" });
    expect(inverseChange("dnsmasq_domain", "set", "d1", null, [row("ip", "192.0.2.53", "192.0.2.54")])?.uuid).toBe("d1");
  });

  it("del: adds the object again with the values it had (what was empty stays out)", () => {
    const change = inverseChange("dhcp_range", "del", "r1", null, [row("start_addr", "192.0.2.100", null), row("end_addr", "192.0.2.150", null), row("description", "", null), row("lease_time", null, null)]);
    expect(change).toEqual({ kind: "dhcp_range", action: "add", fields: { start_addr: "192.0.2.100", end_addr: "192.0.2.150" } });
    expect(change?.uuid).toBeUndefined();
  });

  it("del: an object without any value cannot be created again", () => {
    expect(inverseChange("dhcp_range", "del", "r1", null, [])).toBeNull();
    expect(inverseChange("dhcp_range", "del", "r1", null, [row("description", "", null)])).toBeNull();
  });

  it("every kind of the DNS and DHCP strand and the system rows has an inverse, and no other kind has one", () => {
    const strand: NetworkKind[] = ["dns_host", "dns_forward", "dns_dot", "dhcp_host", "dhcp_range", "kea_subnet", "kea_reservation", "kea_option", "dnsmasq_option", "dnsmasq_boot", "dnsmasq_tag", "dns_host_alias", "dns_acl", "dnsmasq_domain", "kea_peer", "dhcrelay_relay", "dhcrelay_dest", "tunable", "syslog_destination"];
    const settings: NetworkKind[] = ["unbound_settings", "dnsmasq_settings", "kea_settings", "kea_ctrl_agent", "kea_ddns"];
    expect([...UNDO_KINDS].sort()).toEqual([...strand, ...settings].sort());
    for (const kind of settings) {
      expect(inverseChange(kind, "add", null, "u", [row("a", null, "b")])).toBeNull();
      expect(inverseChange(kind, "del", "u", null, [row("a", "x", null)])).toBeNull();
    }
    for (const kind of strand) expect(inverseChange(kind, "add", null, "u", [])).not.toBeNull();
    const others: NetworkKind[] = ["vlan", "vip", "gateway", "route", "interface", "cron_job", "gateway_group", "lagg", "bridge", "loopback", "gre", "gif", "vxlan"];
    for (const kind of others) {
      expect(inverseChange(kind, "add", null, "u", [row("a", null, "b")])).toBeNull();
      expect(inverseChange(kind, "set", "u", "u", [row("a", "x", "y")])).toBeNull();
      expect(inverseChange(kind, "del", "u", null, [row("a", "x", null)])).toBeNull();
    }
  });

  it("a settings object has no uuid: its way back is a set with the old values of what changed, and never an add or a delete", () => {
    const changes = [row("general.valid_lifetime", "4000", "7200"), row("general.interfaces", "lan", "lan,opt1"), row("general.fwrules", "1", "1"), row("general.enabled", null, "1")];
    const back = inverseChange("kea_settings", "set", null, null, changes);
    expect(back).toEqual({ kind: "kea_settings", action: "set", fields: { "general.valid_lifetime": "4000", "general.interfaces": "lan", "general.enabled": "" } });
    expect(back?.uuid).toBeUndefined();
    expect(inverseChange("kea_settings", "set", null, null, [row("general.fwrules", "1", "1")])).toBeNull();
    expect(inverseChange("kea_settings", "add", null, "u", changes)).toBeNull();
    expect(inverseChange("kea_settings", "del", "u", null, changes)).toBeNull();
  });

  it("the way back of the way back works: undoing a counter-change gives the original change", () => {
    const first = [row("server", "192.0.2.5", "192.0.2.6")];
    const back = inverseChange("dns_host", "set", "u1", "u1", first)!;
    expect(inverseChange("dns_host", "set", back.uuid, "u1", Object.entries(back.fields).map(([f, v]) => row(f, "192.0.2.6", v)))?.fields).toEqual({ server: "192.0.2.6" });
  });
});
