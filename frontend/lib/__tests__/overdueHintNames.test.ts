import { describe, expect, it } from "vitest";
import { translate, translateServerText, type Language } from "@/lib/i18n";

// The alarm "the partner has not received the change" tells the person where to click. The words must be the ones of the interface in that language: in German the tab
// is "Abgleich", not "Vergleich" (live test H, F-H4), and the button is the one the DNS page and the comparison show.
const DE: Language = "de";
const EN: Language = "en";
const HINT_DE = "Der Partner hat die Änderung noch nicht bekommen: OPNsense gleicht nur ab, wenn jemand den Abgleich auslöst. In OPNexus unter Netzwerk › Abgleich oder auf der DNS-Seite „Jetzt mit dem Partner abgleichen“ wählen.";

describe("the hint of the overdue sync alarm names the tab and the button as the interface does", () => {
  it("German: the tab and the button are spelled like the navigation and the banner", () => {
    expect(HINT_DE).toContain(`Netzwerk › ${translate(DE, "nav.items.network-compare")}`);
    expect(HINT_DE).toContain(`„${translate(DE, "hasync.syncNow")}“`);
  });

  it("English: the same two names from the English interface", () => {
    const text = translateServerText(EN, HINT_DE);
    expect(text).not.toBe(HINT_DE);
    expect(text).toContain(`Network › ${translate(EN, "nav.items.network-compare")}`);
    expect(text).toContain(`"${translate(EN, "hasync.syncNow")}"`);
  });
});
