import { describe, expect, it } from "vitest";
import { translateServerText } from "@/lib/i18n";

// 1.47 live re-test S: texts the maintenance routes send as German source text must read in English in the English interface (D1, D2, D6).
describe("maintenance server texts in English", () => {
  it("the diagnosis of a handover that did not take effect (D1) and the note of the superseded handover (D2)", () => {
    const diagnosis = "CARP-Übergabe nicht wirksam: Der Wartungsmodus ist gesetzt, aber der Demotion-Zähler dieser Firewall ist 0. Sie senkt ihre Priorität nicht, der Partner übernimmt deshalb nicht. Den Wartungsmodus mit „CARP-Normalbetrieb herstellen“ beenden und die Übergabe wiederholen.";
    expect(translateServerText("en", diagnosis)).toContain("End maintenance mode with \"Restore CARP normal operation\"");
    expect(translateServerText("en", diagnosis)).not.toMatch(/[äöüÄÖÜ]/);
    expect(translateServerText("en", "Durch „CARP-Normalbetrieb herstellen“ beendet: Der Wartungsmodus dieser Firewall wurde wieder ausgeschaltet. Kein bestätigter Abschluss der Übergabe."))
      .toBe("Ended by \"Restore CARP normal operation\": maintenance mode of this firewall was switched off again. The handover was not confirmed as completed.");
  });

  it("the audit hint of a handover that took effect after it was closed by hand (late review M2)", () => {
    expect(translateServerText("en", "Die Übergabe wirkte nach dem Schließen von Hand: Die Firewall ist im Wartungsmodus. Die gewünschte automatische Rückschaltung läuft trotzdem."))
      .toBe("The handover took effect after it was closed by hand: the firewall is in maintenance mode. The automatic switch-back you asked for still runs.");
  });

  it("a failed connection names its reason in English, never a bare colon (D6)", () => {
    expect(translateServerText("en", "Verbindung zu test-fw-2 fehlgeschlagen: Zeitüberschreitung: keine Antwort von /core/firmware/info innerhalb von 10 s"))
      .toBe("Connection to test-fw-2 failed: Timeout: no answer from /core/firmware/info within 10 s");
    expect(translateServerText("en", "Verbindung zu test-fw-2 fehlgeschlagen: Zeitüberschreitung: keine Antwort von /core/firmware/info"))
      .toBe("Connection to test-fw-2 failed: Timeout: no answer from /core/firmware/info");
    expect(translateServerText("en", "Die installierte Version konnte nicht gelesen werden (die Paketliste der Firewall antwortet nicht). Updates sind gesperrt, bis sie lesbar ist."))
      .toBe("The installed version could not be read (the package list of the firewall does not answer). Updates are locked until it can be read.");
  });
});
