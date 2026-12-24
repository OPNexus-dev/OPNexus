import { describe, expect, it } from "vitest";
import { translate, type Language } from "@/lib/i18n";

// RV33: the review table shows "<label>: Yes" for a switch. A firewall field that is stored negated (monitor_disable, no_resolv, ...) must have a label that names the
// negated state, otherwise "Monitoring: Yes" reads as the opposite of what is written.
const NEGATED = ["monitor_disable", "no_private_reverse", "no_resolv", "no_hosts", "dhcp.nosync", "general.noreglladdr6", "general.noregrecords"];
const WORDS: Record<Language, RegExp> = {
  en: /\b(disabled|not|left out)\b/i,
  de: /(deaktiviert|nicht|ausgenommen)/i,
};

describe("labels of fields that are stored negated", () => {
  it.each<Language>(["en", "de"])("name the negated state in %s", (lang) => {
    for (const field of NEGATED) {
      const label = translate(lang, `network.field.${field}`);
      expect(label, field).not.toBe(`network.field.${field}`);
      expect(label, field).toMatch(WORDS[lang]);
    }
  });
});
