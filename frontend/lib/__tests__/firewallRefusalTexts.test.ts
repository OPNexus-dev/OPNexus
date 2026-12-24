import { describe, expect, it } from "vitest";
import { translate, translateServerText, type Language } from "@/lib/i18n";

const EN: Language = "en";
const DE: Language = "de";

// Fix A (1.47 live test): the sentences the server builds from a firewall's refusal; German is the source text, English comes from the table.
describe("the refusal of a firewall in English", () => {
  it("the category that rules still use, with and without names, with and without the firewall in front", () => {
    expect(translateServerText(EN, "Kategorie wird noch von Regeln benutzt: a, b")).toBe("Category is still used by rules: a, b");
    expect(translateServerText(EN, "Kategorie wird noch von Regeln benutzt: a, b, c und weitere")).toBe("Category is still used by rules: a, b, c and more");
    expect(translateServerText(EN, "Kategorie wird noch von Regeln benutzt")).toBe("Category is still used by rules");
    expect(translateServerText(EN, "fw-B: Kategorie wird noch von Regeln benutzt: hand-rule")).toBe("fw-B: Category is still used by rules: hand-rule");
    expect(translateServerText(DE, "Kategorie wird noch von Regeln benutzt: a")).toBe("Kategorie wird noch von Regeln benutzt: a");
  });

  it("the frame around the firewall's own (English) message", () => {
    expect(translateServerText(EN, "NPTv6-Regel ändern von Firewall nicht bestätigt: trackif: The rule interface requires a prefix ID for association."))
      .toBe("Change NPTv6 rule: not confirmed by the firewall — trackif: The rule interface requires a prefix ID for association.");
  });

  it("the automatic rollback", () => {
    expect(translateServerText(EN, "Automatisch zurückgenommen, weil nicht rechtzeitig bestätigt")).toBe("Automatically rolled back because it was not confirmed in time");
  });

  it("the codes of the delete check have both texts, with the right plural", () => {
    expect(translate(EN, "errors.CATEGORY_IN_USE_ON_HOST", { host: "fw-B", count: 1 })).toContain("on fw-B one rule uses this category");
    expect(translate(EN, "errors.CATEGORY_IN_USE_ON_HOST", { host: "fw-B", count: 3 })).toContain("3 rules use this category");
    expect(translate(DE, "errors.CATEGORY_IN_USE_ON_HOST", { host: "fw-B", count: 1 })).toContain("benutzt eine Regel");
    expect(translate(DE, "errors.CATEGORY_IN_USE_ON_HOST", { host: "fw-B", count: 2 })).toContain("benutzen 2 Regeln");
    expect(translate(EN, "errors.CATEGORY_USE_CHECK_FAILED", { host: "fw-B" })).toContain("fw-B");
    expect(translate(DE, "errors.CATEGORY_USE_CHECK_FAILED", { host: "fw-B" })).toContain("fw-B");
  });
});
