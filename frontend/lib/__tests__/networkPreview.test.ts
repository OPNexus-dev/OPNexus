import { describe, expect, it } from "vitest";
import de from "@/lib/i18n/de.json";
import { RETRY_CODES } from "@/lib/approvalView";
import { translate, translateReasonParams, translateServerParams } from "@/lib/i18n";
import { choiceLabel, riskParams, valueLabel } from "@/lib/networkPreview";

const say = (language: "en" | "de", key: string, params?: Record<string, string>) => translate(language, key, params);
const tIn = (language: "en" | "de") => (key: string, params?: Record<string, string>) => say(language, key, params);

describe("service names in the notes of a preview (H-3)", () => {
  it("Kea and dnsmasq are written as names, not as the id the server sends", () => {
    const warning = { code: "dhcp_service_restart", params: { service: "kea" } };
    expect(riskParams(tIn("en"), warning)).toEqual({ service: "Kea" });
    expect(say("de", "network.warnings.dhcp_service_restart", riskParams(tIn("de"), warning))).toContain("startet Kea neu");
    expect(say("de", "network.warnings.dhcp_service_restart", riskParams(tIn("de"), { code: "x", params: { service: "dnsmasq" } }))).toContain("startet dnsmasq neu");
    expect(say("en", "network.warnings.dhcp_ha_sync_target", riskParams(tIn("en"), { code: "x", params: { service: "kea", source: "fw-a" } }))).toContain("receives Kea settings");
  });

  it("a service nobody knows and the other parameters stay as they are", () => {
    expect(riskParams(tIn("en"), { code: "x", params: { service: "unheard", address: "192.0.2.1" } })).toEqual({ service: "unheard", address: "192.0.2.1" });
    expect(riskParams(tIn("en"), { code: "x", params: {} })).toEqual({});
  });
});

describe("the items of the config sync are named, not shown as ids (1.46)", () => {
  const warning = { code: "hasync_copies_all", params: { items: "aliases, nat, rules" } };
  it("English and German names, joined", () => {
    expect(riskParams(tIn("en"), warning)).toEqual({ items: "Aliases, NAT, Firewall rules" });
    expect(riskParams(tIn("de"), warning)).toEqual({ items: "Aliase, NAT, Firewall-Regeln" });
    expect(say("de", "network.warnings.hasync_copies_all", riskParams(tIn("de"), warning))).toContain("nicht nur Kea: Aliase, NAT, Firewall-Regeln.");
  });
  it("an id the list does not know stays as it is, and other warnings are left alone", () => {
    expect(riskParams(tIn("en"), { code: "hasync_copies_all", params: { items: "nat, newthing" } })).toEqual({ items: "NAT, newthing" });
    expect(riskParams(tIn("en"), { code: "other", params: { items: "rules" } })).toEqual({ items: "rules" });
  });
});

describe("a value that is an id on the firewall shows its name (H-3)", () => {
  const plan = { labels: { subnet: { "s-1": "192.0.2.0/24" } } };
  it("the name when the server sent one, nothing otherwise", () => {
    expect(valueLabel(plan, "subnet", "s-1")).toBe("192.0.2.0/24");
    expect(valueLabel(plan, "subnet", "s-2")).toBeNull();
    expect(valueLabel(plan, "ip_address", "s-1")).toBeNull();
    expect(valueLabel(plan, "subnet", null)).toBeNull();
    expect(valueLabel({}, "subnet", "s-1")).toBeNull();
  });
  it("a list of ids (own options, dnsmasq tags) is named id by id; an id the server did not name stays as it is (P2-14)", () => {
    const list = { labels: { option: { "o-1": "tftp (66)", "o-2": "boot (67)" } } };
    expect(valueLabel(list, "option", "o-1,o-2")).toBe("tftp (66), boot (67)");
    expect(valueLabel(list, "option", "o-1,o-9")).toBe("tftp (66), o-9");
    expect(valueLabel(list, "option", "o-8,o-9")).toBeNull();
    expect(valueLabel(list, "option", "o-2")).toBe("boot (67)");
  });
});

describe("NETWORK_ACK_STALE (Q7-03)", () => {
  const message = (language: "en" | "de", params: Record<string, string>) =>
    say(language, "errors.NETWORK_ACK_STALE", translateReasonParams(language, "NETWORK_ACK_STALE", translateServerParams(language, params)));

  it("names the risks that apply now, in words", () => {
    const text = message("en", { seen: "dhcp_opnexus_address_unknown", now: "dhcp_opnexus_address, tunable_change" });
    expect(text).toContain("Nothing was changed");
    expect(text).not.toContain("tunable_change");
    expect(text).toContain("Tunables change");
    expect(message("de", { seen: "tunable_change", now: "none" })).toContain("Es gelten jetzt: keine.");
  });

  it("has a German text of its own", () => {
    expect(de.errors.NETWORK_ACK_STALE).toContain("Es wurde nichts geändert");
  });

  it("puts the request of an approval back to open: nothing was written before the refusal", () => {
    expect(RETRY_CODES).toContain("NETWORK_ACK_STALE");
  });
});

describe("choiceLabel: a value of a select in the words of the form (RV38)", () => {
  const template = { interface: { options: [{ value: "wan", label: "WAN" }] }, mode: { options: [{ value: "ipalias", label: "IP Alias" }] }, network: { options: null } };
  it("the label of the choice; null for an empty value, an unknown value, a field without choices and no template", () => {
    expect(choiceLabel(tIn("en"), template, "interface", "wan")).toBe("WAN");
    expect(choiceLabel(tIn("en"), template, "mode", "ipalias")).toBe("IP Alias");
    expect(choiceLabel(tIn("en"), template, "mode", "carp")).toBeNull();
    expect(choiceLabel(tIn("en"), template, "mode", "")).toBeNull();
    expect(choiceLabel(tIn("en"), template, "mode", null)).toBeNull();
    expect(choiceLabel(tIn("en"), template, "network", "x")).toBeNull();
    expect(choiceLabel(tIn("en"), template, "other", "x")).toBeNull();
    expect(choiceLabel(tIn("en"), null, "mode", "ipalias")).toBeNull();
  });
});
