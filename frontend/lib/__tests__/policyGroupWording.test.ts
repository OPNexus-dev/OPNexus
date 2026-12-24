import { describe, expect, it } from "vitest";
import { translate } from "@/lib/i18n";
import type { Language } from "@/lib/i18n";

const EN: Language = "en";
const DE: Language = "de";

describe("policy hierarchy wording (not confused with device groups)", () => {
  it.each(["ph.groupTree", "ph.noGroups", "ph.selectGroup", "ph.editGroup", "ph.newGroup"])(
    "%s calls them policy groups in both languages",
    (key) => {
      const english = translate(EN, key);
      const german = translate(DE, key);
      expect(english.toLowerCase()).toContain("policy group");
      expect(german).toContain("Richtliniengruppe");
    },
  );

  it("the empty state points to the device groups page", () => {
    expect(translate(EN, "ph.noGroups")).toMatch(/device groups/i);
    expect(translate(DE, "ph.noGroups")).toMatch(/Gerätegruppen/);
  });
});
