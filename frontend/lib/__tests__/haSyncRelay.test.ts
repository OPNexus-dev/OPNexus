import { describe, expect, it } from "vitest";
import { blockText, syncKey } from "@/lib/haSync";
import { riskParams } from "@/lib/networkPreview";
import { translate, translateCount, type Language } from "@/lib/i18n";

// 1.46 V3a: the texts of the DHCP relay sync and of the relay's own protection, in both languages (the plural forms are ICU, not "(n)")
const key = (k: string, params?: Record<string, string>) => (params ? `${k}:${JSON.stringify(params)}` : k);

describe("the sync dialog's texts for the relay", () => {
  it("syncKey: the DHCP relay has its own wording, Kea keeps the old keys", () => {
    expect(syncKey("kea", "title")).toBe("hasync.title");
    expect(syncKey("dhcrelay", "title")).toBe("hasync.relay.title");
    expect(syncKey("dhcrelay", "state.running")).toBe("hasync.relay.state.running");
  });

  it("blockText: the relay variants are chosen by the item the server names, Kea's blocks are unchanged", () => {
    const b = (code: string, params: Record<string, unknown>) => ({ code, params }) as never;
    expect(blockText(key, b("hasync_not_source", { role: "none", source: "" }))).toBe("network.blocks.hasync_not_source");
    expect(blockText(key, b("hasync_not_source", { role: "none", source: "", item: "dhcrelay" }))).toBe("network.blocks.hasync_not_source_relay");
    expect(blockText(key, b("hasync_not_source", { role: "unknown", item: "dhcrelay" }))).toBe("network.blocks.hasync_not_source_unknown_relay");
    expect(blockText(key, b("hasync_not_source", { role: "receiver", source: "fw-b", item: "dhcrelay" }))).toContain("network.blocks.hasync_not_source_receiver_relay");
    expect(blockText(key, b("hasync_not_source", { role: "receiver", source: "fw-b" }))).toContain("network.blocks.hasync_not_source_receiver:");
    expect(blockText(key, b("hasync_no_receiver", { item: "dhcrelay" }))).toBe("network.blocks.hasync_no_receiver_relay");
    expect(blockText(key, b("hasync_no_receiver", {}))).toContain("network.blocks.hasync_no_receiver");
    expect(blockText(key, b("hasync_no_relay", {}))).toContain("network.blocks.hasync_no_relay");
  });

  it("riskParams names the area of the 'last entries stay' warning by the name of the comparison's section (H-fixes F-I1)", () => {
    const t = (k: string) => (k === "network.sections.dhcp_hosts" ? "DHCP hosts" : k);
    expect(riskParams(t, { code: "hasync_last_entries_stay", params: { what: "dhcp_hosts", count: 1 } } as never).what).toBe("DHCP hosts");
    expect(riskParams(t, { code: "hasync_last_entries_stay", params: { what: "unknown_area", count: 1 } } as never).what).toBe("unknown_area");
  });

  it("the 'last entries stay' texts exist in both languages with plural forms and name no value", () => {
    for (const lang of ["de", "en"] as Language[]) {
      const warning = translate(lang, "network.warnings.hasync_last_entries_stay", { what: "X", count: 2 });
      expect(warning).not.toContain("network.warnings");
      expect(warning).toContain("X");
      expect(translate(lang, "hasync.lastEntries", { count: 1 })).not.toBe(translate(lang, "hasync.lastEntries", { count: 2 }));
    }
  });

  it("riskParams names the other ticked items of the relay warning like the one of Kea", () => {
    const t = (k: string) => (k === "hasync.item.rules" ? "Firewall rules" : k);
    expect(riskParams(t, { code: "hasync_copies_all_relay", params: { items: "rules, unknown" } } as never).items).toBe("Firewall rules, unknown");
    expect(riskParams(t, { code: "dhcrelay_local_server", params: { servers: "Kea", interface: "lan" } } as never)).toEqual({ servers: "Kea", interface: "lan" });
    const names = (k: string) => (k === "network.service.dhcrelay" ? "DHCP relay" : k);
    expect(riskParams(names, { code: "hasync_partner_restarts", params: { service: "dhcrelay", receivers: "fw-b" } } as never).service).toBe("DHCP relay");
  });
});

describe.each<Language>(["en", "de"])("the 'check afterwards' hint of the relay texts (%s, F-K4)", (language) => {
  // The sync button is blocked while the source has only switched-off relays (hasync_no_relay), so a hint to "check again" there cannot be done with
  // the button: the hints send the reader to the comparison page, named as the navigation names it.
  it.each(["hasync.relay.staleOnPartner", "hasync.relay.processMayRun"])("%s points at the comparison page", (textKey) => {
    const text = translate(language, textKey);
    expect(text).not.toBe(textKey);
    expect(text).toContain(translate(language, "nav.items.network-compare"));
    expect(text).not.toMatch(/then check again|Prüfe danach noch einmal/);
  });
});

describe.each<Language>(["en", "de"])("the plural texts of the relay (%s)", (language) => {
  const text = (code: string, table: string, count: number) => translateCount(language, `network.${table}.${code}`, count, { count: String(count) });
  it("a count of one is singular, anything else plural, with no (n) pseudo plural", () => {
    for (const [code, table] of [["hasync_relay_stale", "warnings"], ["dhcrelay_dest_used_by", "warnings"]] as const) {
      const one = text(code, table, 1);
      const many = text(code, table, 3);
      expect(one, `${language} ${code}`).toContain("1 ");
      expect(many, `${language} ${code}`).toContain("3 ");
      expect(one).not.toBe(many.replace("3", "1"));
      expect(one + many).not.toMatch(/\(n\)|\(s\)|\{|#/);
    }
  });
  it("the verbs follow the count", () => {
    expect(text("dhcrelay_dest_used_by", "warnings", 1)).toBe(language === "en" ? "1 relay uses this destination and forwards to the new addresses after the change." : "1 Relay nutzt dieses Ziel und leitet nach der Änderung an die neuen Adressen weiter.");
    expect(text("dhcrelay_dest_used_by", "warnings", 2)).toBe(language === "en" ? "2 relays use this destination and forward to the new addresses after the change." : "2 Relays nutzen dieses Ziel und leiten nach der Änderung an die neuen Adressen weiter.");
  });
  it("every text the relay protection can send exists in both languages", () => {
    for (const [table, codes] of Object.entries({
      blocks: ["dhcrelay_local_server", "dhcrelay_one_dest_per_family", "dhcrelay_v6_not_yet", "dhcrelay_ha_sync_target", "hasync_no_relay"],
      risks: ["dhcrelay_local_server_idle", "dhcrelay_local_server_unknown", "dhcrelay_port_conflict_dnsmasq", "dhcrelay_opnexus_network"],
      warnings: ["dhcrelay_cluster_no_carp", "dhcrelay_dest_no_subnet", "dhcrelay_ha_sync_unknown", "hasync_copies_all_relay"],
    })) {
      for (const code of codes) expect(translate(language, `network.${table}.${code}`), `${table}.${code}`).not.toBe(`network.${table}.${code}`);
    }
  });
});
