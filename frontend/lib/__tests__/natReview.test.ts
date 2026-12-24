import { describe, expect, it } from "vitest";
import { natFieldLabel, natValue } from "@/lib/natReview";
import { translate, type TranslationParams } from "@/lib/i18n";

const EN = "en" as const;       // a variable, so that the i18n check does not read the language code as a key
const DE = "de" as const;
const en = (key: string, params?: TranslationParams) => translate(EN, key, params);
const de = (key: string, params?: TranslationParams) => translate(DE, key, params);

describe("the review of port forwards and 1:1 NAT reads like the rule dialog (RV3, R10)", () => {
  it("names the fields in words", () => {
    expect(natFieldLabel(en, "natreflection")).toBe("NAT reflection");
    expect(natFieldLabel(en, "local-port")).toBe("Redirect to port");
    expect(natFieldLabel(en, "source_not")).toBe("Source inverted");
    expect(natFieldLabel(en, "pass")).toBe("Filter rule");
    expect(natFieldLabel(en, "enabled")).toBe("Active");
    expect(natFieldLabel(de, "natreflection")).toBe("NAT-Reflection");
    expect(natFieldLabel(en, "something_new")).toBe("something_new");                 // an unknown field keeps its name
  });

  it("writes an address object as an address, not as JSON", () => {
    expect(natValue(en, "source", { network: "any", port: "", not: "0" })).toBe("any");
    expect(natValue(en, "destination", { network: "203.0.113.10", port: "8443", not: "0" })).toBe("203.0.113.10:8443");
    expect(natValue(en, "source", { network: "198.51.100.0/24", port: "", not: "1" })).toBe("not 198.51.100.0/24");
    expect(natValue(de, "source", { network: "198.51.100.0/24", port: "", not: "1" })).toBe("nicht 198.51.100.0/24");
    expect(natValue(en, "destination", { network: "", port: "", not: "0" })).toBe("—");
  });

  it("writes the flags as yes and no and the reflection and filter rule in words", () => {
    expect(natValue(en, "enabled", "0")).toBe("No");
    expect(natValue(en, "source_not", "1")).toBe("Yes");
    expect(natValue(de, "disabled", "0")).toBe("Nein");
    expect(natValue(en, "natreflection", "")).toBe("System default");
    expect(natValue(en, "natreflection", "purenat")).toBe("Enabled");
    expect(natValue(en, "natreflection", "disable")).toBe("Disabled");
    expect(natValue(en, "pass", "")).toContain("none");
    expect(natValue(en, "type", "binat")).toBe("BINAT · bidirectional");
  });

  it("leaves plain values as they are and shows an empty one as a dash", () => {
    expect(natValue(en, "target", "192.0.2.10")).toBe("192.0.2.10");
    expect(natValue(en, "local-port", "")).toBe("—");
    expect(natValue(en, "target", null)).toBe("—");
    expect(natValue(en, "other", { a: "1", b: "" })).toBe("a: 1");
  });
});
