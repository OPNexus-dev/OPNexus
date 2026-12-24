import { describe, expect, it } from "vitest";
import { FLAG_FIELDS, NETWORK_FLAG_FIELDS, flagText, isCheckField, isFlagField, reviewValue } from "@/lib/reviewValue";
import { translate, type TranslationParams } from "@/lib/i18n";

const EN = "en" as const;       // a variable, so that the i18n check does not read the language code as a key
const DE = "de" as const;
const en = (key: string, params?: TranslationParams) => translate(EN, key, params);
const de = (key: string, params?: TranslationParams) => translate(DE, key, params);

describe("the review tables show a switch as Yes/No, never as 1/0 (RV12)", () => {
  it("turns the switches of a payload into Yes/No in both languages", () => {
    for (const field of ["enabled", "disabled", "log", "quick", "source_not", "destination_not", "not", "auto"]) {
      expect(reviewValue(en, field, "1")).toBe("Yes");
      expect(reviewValue(en, field, "0")).toBe("No");
      expect(reviewValue(de, field, "1")).toBe("Ja");
      expect(reviewValue(de, field, "0")).toBe("Nein");
    }
    expect(reviewValue(en, "enabled", true)).toBe("Yes");
    expect(reviewValue(en, "log", false)).toBe("No");
    expect(reviewValue(de, "enabled", 1)).toBe("Ja");
    expect(reviewValue(de, "enabled", 0)).toBe("Nein");
  });

  it("knows a switch of a VPN change by the last part of its name", () => {
    expect(reviewValue(en, "server.enabled", "1")).toBe("Yes");
    expect(reviewValue(en, "child.enabled", "0")).toBe("No");
    expect(reviewValue(de, "server.disableroutes", "0")).toBe("Nein");
    expect(isFlagField("peer.enabled")).toBe(true);
    expect(isFlagField("peer.keepalive")).toBe(false);
  });

  it("RV23: received-on-not and counters (the 'All fields' of the baseline) are switches; a number or text under another name is not, and a '-not' name with a number stays", () => {
    expect(reviewValue(en, "received-on-not", "0")).toBe("No");
    expect(reviewValue(de, "received-on-not", "1")).toBe("Ja");
    expect(reviewValue(en, "counters", 0)).toBe("No");
    expect(reviewValue(en, "counters", 5)).toBe("5");
    expect(reviewValue(en, "some-other-not", "1")).toBe("Yes");
    expect(reviewValue(en, "some-other-not", "abc")).toBe("abc");
    expect(isFlagField("disablereplyto")).toBe(true);
    expect(isFlagField("notes")).toBe(false);
    expect(isFlagField("cannot")).toBe(false);
  });

  it("leaves numbers, text and every other field as they are", () => {
    expect(reviewValue(en, "keepalive", "1")).toBe("1");
    expect(reviewValue(en, "peer.keepalive", "0")).toBe("0");
    expect(reviewValue(en, "port", "1")).toBe("1");
    expect(reviewValue(en, "mtu", 0)).toBe("0");
    expect(reviewValue(en, "sequence", "1")).toBe("1");
    expect(reviewValue(en, "enabled", "10")).toBe("10");          // a switch name, but not a switch value
    expect(reviewValue(en, "enabled", "yes")).toBe("yes");
    expect(reviewValue(en, "enabled", 2)).toBe("2");
    expect(reviewValue(en, "description", "1")).toBe("1");        // free text
    expect(reviewValue(en, "descr", "0")).toBe("0");
    expect(reviewValue(en, "enabled", null)).toBe("—");
    expect(reviewValue(en, "enabled", "")).toBe("—");
    expect(reviewValue(en, "interfaces", ["lan"])).toBe('["lan"]');
  });

  it("returns what the caller shows for anything that is not a switch", () => {
    expect(reviewValue(en, "source_net", "any", "ANY")).toBe("ANY");
    expect(reviewValue(en, "enabled", "1", "1")).toBe("Yes");
    expect(flagText(en, "port", "1")).toBeNull();
  });

  it("a checkbox of a network dialog counts by the form, with the strict value test", () => {
    expect(reviewValue(en, "general.dnssec", "1", undefined, true)).toBe("Yes");
    expect(reviewValue(de, "advanced.hideversion", "0", undefined, true)).toBe("Nein");
    expect(reviewValue(en, "general.dnssec", "1")).toBe("1");     // not asked as a switch: stays
    expect(reviewValue(en, "ttl", "1", undefined, false)).toBe("1");
    expect(reviewValue(en, "hostname", "1", undefined, true)).toBe("Yes");   // the caller said so; the value is a switch value
    expect(isCheckField("dns_host", "enabled")).toBe(true);
    expect(isCheckField("dns_host", "hostname")).toBe(false);
    expect(isCheckField("unbound_settings", "general.dnssec")).toBe(true);
    expect(isCheckField("unbound_settings", "general.port")).toBe(false);
    expect(isCheckField("no_such_kind", "enabled")).toBe(false);
    expect(NETWORK_FLAG_FIELDS.has("general.dnssec")).toBe(true);
    expect(NETWORK_FLAG_FIELDS.has("port")).toBe(false);
  });

  it("the list of switches holds no number-like name", () => {
    for (const name of ["port", "mtu", "keepalive", "sequence", "tag", "vhid", "advbase", "lifetime", "ttl"]) {
      expect(FLAG_FIELDS.has(name)).toBe(false);
      expect(NETWORK_FLAG_FIELDS.has(name)).toBe(false);
    }
  });
});
