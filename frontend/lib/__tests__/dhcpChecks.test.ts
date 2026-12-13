import { describe, expect, it } from "vitest";
import de from "@/lib/i18n/de.json";
import en from "@/lib/i18n/en.json";
import { CHECK_ITEM_REASONS, CHECK_KEYS, CHECK_KINDS, CHECK_OWN, CHECK_REASONS, checkKey, DhcpFinding, groupFindings, itemRefs, refRowId } from "@/lib/dhcp";

const f = (id: string, severity: DhcpFinding["severity"], passed: boolean | null): DhcpFinding => ({ id, severity, passed, params: {} });

describe("groupFindings", () => {
  it("puts what was found first (errors, then warnings, then notes), then the undecided, then what passed", () => {
    const g = groupFindings([
      f("dhcp.reservation_in_pool", "info", false), f("dhcp.range_overlap", "error", false), f("dhcp.duplicate_ip", "error", true), f("dhcp.reservation_lease_conflict", "warning", null),
      f("dhcp.range_outside_interface_net", "warning", false), f("dhcp.kea_autocollect", "info", true),
    ]);
    expect(g.found.map((x) => x.id)).toEqual(["dhcp.range_overlap", "dhcp.range_outside_interface_net", "dhcp.reservation_in_pool"]);
    expect(g.undecided.map((x) => x.id)).toEqual(["dhcp.reservation_lease_conflict"]);
    expect(g.passed.map((x) => x.id)).toEqual(["dhcp.duplicate_ip", "dhcp.kea_autocollect"]);
  });

  it("keeps the order of the catalogue within a severity", () => {
    const g = groupFindings([f("dhcp.a", "warning", false), f("dhcp.b", "warning", false), f("dhcp.c", "warning", false)]);
    expect(g.found.map((x) => x.id)).toEqual(["dhcp.a", "dhcp.b", "dhcp.c"]);
  });
});

describe("helpers", () => {
  it("checkKey drops the prefix of the id", () => {
    expect(checkKey("dhcp.range_overlap")).toBe("range_overlap");
  });

  it("itemRefs gives both objects of a pair, the object itself, or nothing", () => {
    const a = { service: "dnsmasq" as const, kind: "dhcp_range" as const, uuid: "u1" };
    const b = { service: "kea" as const, kind: "kea_subnet" as const, uuid: "u2" };
    expect(itemRefs({ a, b, n: 2 })).toEqual([a, b]);
    expect(itemRefs({ ...a, reason: "outside" })).toHaveLength(1);
    expect(itemRefs({ service: "dnsmasq", ranges: 2, reservations: 1 })).toEqual([]);
  });

  it("refRowId is the uuid, and nothing for an ISC entry (it has no row of its own)", () => {
    expect(refRowId({ service: "dnsmasq", kind: "dhcp_host", uuid: "u1" })).toBe("u1");
    expect(refRowId({ service: "isc", kind: "isc_staticmap", interface: "lan" })).toBeNull();
  });
});

describe("texts", () => {
  type Tree = { [key: string]: string | Tree };
  const checks = (catalog: unknown) => ((catalog as { network: { dhcp: { checks: Tree } } }).network.dhcp.checks);
  for (const [name, catalog] of [["en", en], ["de", de]] as const) {
    it(`${name}: every check, reason, kind and item reason the card builds has a text`, () => {
      const c = checks(catalog);
      for (const key of CHECK_KEYS) expect(Object.keys(c[key] as Tree).sort(), key).toEqual(["text", "title"]);
      for (const key of CHECK_REASONS) expect(typeof (c.reason as Tree)[key], key).toBe("string");
      for (const key of CHECK_KINDS) expect(typeof (c.kind as Tree)[key], key).toBe("string");
      for (const key of CHECK_ITEM_REASONS) expect(typeof (c.itemReason as Tree)[key], key).toBe("string");
      for (const key of CHECK_OWN) expect(typeof (c.own as Tree)[key], key).toBe("string");
      for (const key of ["error", "warning", "info"]) expect(typeof (c.severity as Tree)[key], key).toBe("string");
    });
  }
  it("the catalogue holds the two option checks of P2-14, and a reason for a check that was not read", () => {
    expect(CHECK_KEYS).toContain("option_unused");
    expect(CHECK_KEYS).toContain("boot_without_tftp");
    expect(CHECK_KEYS).toContain("kea_and_dnsmasq");
    expect(CHECK_KEYS).toContain("isc_and_other");
    expect(CHECK_REASONS).toContain("not_read");
    expect(CHECK_REASONS).toContain("refs_incomplete");
    expect(CHECK_KINDS).toContain("kea_option");
  });
  it("the German texts speak to the reader in the Du form", () => {
    expect(JSON.stringify(checks(de))).not.toMatch(/\bSie\b|\bIhre?\b/);
  });
});
