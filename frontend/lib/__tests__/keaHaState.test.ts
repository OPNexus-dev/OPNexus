import { describe, expect, it } from "vitest";
import de from "@/lib/i18n/de.json";
import en from "@/lib/i18n/en.json";
import { KEA_STATE_REASONS, KEA_STATE_WORDS, keaStateTime, keaStateWord } from "@/lib/dhcp";

describe("Kea HA state helpers", () => {
  it("shows the clock of the firewall as it is, and never lets an unknown word through", () => {
    expect(keaStateTime("2026-12-14T22:44:01")).toBe("2026-12-14 22:44:01");
    expect(keaStateTime(null)).toBe("");
    expect(keaStateWord("hot-standby")).toBe("hot-standby");
    expect(keaStateWord("undefined")).toBe("undefined");
    expect(keaStateWord("communication-recovery")).toBe("unknown");
    expect(keaStateWord(null)).toBe("unknown");
  });
});

describe("texts of dhcp.kea.state", () => {
  type Tree = { [key: string]: string | Tree };
  const tree = (catalog: unknown) => (catalog as { dhcp: { kea: { state: Tree } } }).dhcp.kea.state;
  for (const [name, catalog] of [["en", en], ["de", de]] as const) {
    it(`${name}: every state word, reason and line the block builds has a text`, () => {
      const k = tree(catalog);
      for (const w of KEA_STATE_WORDS) expect(typeof (k.word as Tree)[w], w).toBe("string");
      for (const r of KEA_STATE_REASONS) expect(typeof (k.reason as Tree)[r], r).toBe("string");
      expect(typeof (k.reason as Tree).unknown).toBe("string");
      for (const key of ["title", "forbidden", "unavailable", "node", "partner", "changedAt", "dhcp", "dhcp_on", "dhcp_off", "dhcp_unknown", "interrupted", "interruptedFor",
        "serviceOff", "noLine", "truncated", "clock", "recent", "restarted", "changed", "loadFailed", "partnerLive", "configFailed"]) expect(typeof k[key], key).toBe("string");
      for (const key of ["title", "text", "detail", "dhcpOff", "notRegistered"]) expect(typeof (k.single_node as Tree)[key], key).toBe("string");
      // the right that is needed is named, the way OPNsense calls it
      expect(String(k.forbidden)).toContain("page-diagnostics-logs-kea");
    });
  }
  it("the German texts speak to the reader in the Du form", () => {
    expect(JSON.stringify(tree(de))).not.toMatch(/\bSie\b|\bIhre?\b/);
  });
  it("the two alarm settings are in both catalogues", () => {
    for (const catalog of [en, de]) {
      const field = (catalog as { settings: { system: { field: Record<string, { label: string; hint: string }> } } }).settings.system.field;
      for (const key of ["kea_ha_alarm_enabled", "kea_ha_alarm_minutes"]) expect(field[key].label.length, key).toBeGreaterThan(3);
    }
  });
});
