import { describe, expect, it } from "vitest";
import { translateServerText } from "@/lib/i18n";

// Guarded Change messages as the engine assembles them at runtime (several fragments, values inside values). The guard
// scripts/check_server_texts.py only sees the single literals, so the joined forms are pinned here.
const en = (text: string) => translateServerText("en", text);
const GERMAN = /[äöüÄÖÜß]|\b(nicht|wurde|werden|wird|keine|kein|und|oder|mit|von|nach|bis|auf)\b/;

describe("Guarded Change server texts in the English interface", () => {
  it("overdue with and without the last known firewall state", () => {
    const tail = ". Keine maximale Rückrollzeit garantiert, solange z. B. eine fremde Konfigurationssperre gehalten wird oder die Firewall nicht antwortet.";
    expect(en("Frist überschritten: Rückbau auf der Firewall nicht nachgewiesen (zuletzt bekannter Firewall-Zustand: armed)" + tail))
      .toBe("Deadline exceeded: rollback on the firewall not proven (last known firewall state: armed). No maximum rollback time is guaranteed while, for example, a foreign configuration lock is held or the firewall does not answer.");
    expect(en("Frist überschritten: Rückbau auf der Firewall nicht nachgewiesen" + tail)).not.toMatch(GERMAN);
  });

  it("linked operation: CARP problem with pass-rule hint inside the refusal", () => {
    const text = "Verbundener Vorgang nicht bestätigt: VHID 56: nicht genau ein MASTER (test-fw-5: MASTER, test-fw-6: MASTER)"
      + " – auf test-fw-6 lässt das Regelwerk keine CARP-Ankündigungen herein (pass-Regel für CARP auf der Schnittstelle fehlt)"
      + " – alle Firewalls werden zurückgebaut.";
    expect(en(text)).toBe("Linked operation not confirmed: VHID 56: not exactly one MASTER (test-fw-5: MASTER, test-fw-6: MASTER)"
      + " – on test-fw-6 the rule set lets no CARP advertisements in (pass rule for CARP on the interface is missing)"
      + " – all firewalls are rolled back.");
  });

  it("linked operation: partner failed before anything changed here", () => {
    expect(en("Verbundener Vorgang: Partner test-fw-5 endete mit „failed“ – alle Firewalls werden zurückgebaut. Hier wurde nichts geändert."))
      .toBe("Linked operation: partner test-fw-5 ended with “failed” – all firewalls are rolled back. Nothing was changed here.");
  });

  it("split rollout and rolled-back rollout", () => {
    expect(en("Verbundener Vorgang NICHT einheitlich: bestätigt auf test-fw-5; nicht bestätigt auf test-fw-6 (rolled_back). "
      + "Prüfe die Firewalls und gleiche sie von Hand an."))
      .toBe("Linked operation NOT uniform: confirmed on test-fw-5; not confirmed on test-fw-6 (rolled_back). Check the firewalls and align them by hand.");
    expect(en("Verbundener Vorgang zurückgebaut: test-fw-5 (rolled_back), test-fw-6 (rolled_back)"))
      .toBe("Linked operation rolled back: test-fw-5 (rolled_back), test-fw-6 (rolled_back)");
  });

  it("failed rollback joined with its manual action", () => {
    const text = "Rückbau fehlgeschlagen oder nicht nachweisbar. Der Rückbau konnte nicht abgeschlossen oder nicht nachgewiesen werden. "
      + "Die unbestätigte Änderung kann noch aktiv sein. Stelle die Ausgangswerte (Vergleich) von Hand in OPNsense her, wende den Filter an, prüfe und quittiere hier.";
    expect(en(text)).not.toMatch(GERMAN);
    expect(en(text)).toContain("Rollback failed or cannot be proven. The rollback could not be completed or proven.");
  });

  it("effect not proven, with the plugin's reason or without a proof", () => {
    expect(en("Wirksamkeit der Änderung nicht nachgewiesen (Plugin ohne Wirksamkeitsnachweis?)"))
      .toBe("Effect of the change not proven (plugin without effect proof?)");
    expect(en("Wirksamkeit der Änderung nicht nachgewiesen: label not in pf")).toBe("Effect of the change not proven: label not in pf");
  });

  it("pre-check refusal with codes, other installation with and without deadline", () => {
    expect(en("Vorabprüfung: Abdeckung nicht bestätigt (ruleset_changed, alias_unknown)"))
      .toBe("Pre-check: coverage not confirmed (ruleset_changed, alias_unknown)");
    expect(en("Guarded Change: Auf test-fw-6 läuft ein Vorgang einer anderen OPNexus-Installation (inst-a, Frist bis 2026-12-09T03:00:00Z). "
      + "Schreibzugriffe dieser Installation sind bis zum Ende des Vorgangs gesperrt."))
      .toBe("Guarded Change: an operation of another OPNexus installation is running on test-fw-6 (inst-a, deadline 2026-12-09T03:00:00Z). "
        + "Writes of this installation are locked until the operation ends.");
    expect(en("Guarded Change: Auf test-fw-6 läuft ein Vorgang einer anderen OPNexus-Installation (unbekannt (OPNexus vor Beta 1.5)). "
      + "Schreibzugriffe dieser Installation sind bis zum Ende des Vorgangs gesperrt.")).not.toMatch(GERMAN);
  });

  it("change set part errors name the part and translate the inner error", () => {
    expect(en("Teil 2: Routenfelder fehlen")).toBe("Part 2: Route fields missing");
    expect(en("Teil 1 und Teil 3 ändern dasselbe Objekt")).toBe("Part 1 and part 3 change the same object");
    expect(en("Teil 2: Feld foo ist nicht erlaubt (erlaubt: network, gateway)")).toBe("Part 2: Field foo is not allowed (allowed: network, gateway)");
  });

  it("an older plugin is named with what it cannot do (values in another order in English)", () => {
    expect(en("Firewall für Guarded Change nicht geeignet: Plugin 0.1.30 kann Proben der Art udp nicht (Plugin aktualisieren)"))
      .toBe("Firewall not suitable for Guarded Change: Plugin 0.1.30 cannot run probes of kind udp (update the plugin)");
    expect(en("Plugin 0.1.14 kann bei der Änderungsart rule kein delete (Plugin aktualisieren)"))
      .toBe("Plugin 0.1.14 cannot do delete for the change type rule (update the plugin)");
  });

  it("several problems joined with \"; \" are translated one by one", () => {
    expect(en("Firewall für Guarded Change nicht geeignet: Plugin 0.1.30 kann Proben der Art udp nicht (Plugin aktualisieren); "
      + "Plugin 0.1.30 kann noch nicht mit IPv6 testen (Plugin aktualisieren); OPNsense 26.1 is not a tested version"))
      .toBe("Firewall not suitable for Guarded Change: Plugin 0.1.30 cannot run probes of kind udp (update the plugin); "
        + "Plugin 0.1.30 cannot test with IPv6 yet (update the plugin); OPNsense 26.1 is not a tested version");
  });

  it("German stays as sent", () => {
    const text = "Nachtest fehlgeschlagen";
    expect(translateServerText("de", text)).toBe(text);
  });
  it("effect not proven: readable refusal, no raw code, no German left in English", () => {
    const tail = " — Die Firewall hat sofort lokal zurückgerollt und den Rückbau geprüft.";
    const one = "Änderung nicht angewendet: Die Firewall hat nicht gespeichert, was angefordert war (Feld „protocol“: angefordert „tcp“, gespeichert „TCP“).";
    expect(en(one + tail)).toBe("Change not applied: the firewall did not save what was requested (field “protocol”: requested “tcp”, saved “TCP”)."
      + " — The firewall rolled back locally at once and verified the rollback.");
    expect(en("Änderung nicht angewendet: Die Regel steht nicht im geladenen Regelwerk der Firewall." + tail)).not.toMatch(GERMAN);
    expect(en("Änderung nicht angewendet: Die Wirkung der Änderung ließ sich nicht nachweisen." + tail)).not.toMatch(GERMAN);
  });
  it("pre-test: probe expects an answer but the destination refuses before the change", () => {
    const one = "Die Probe „ok“ erwartet nach der Änderung eine Antwort von 198.18.110.61:18081, doch das Ziel lehnt die Verbindung schon vorher ab (Port geschlossen oder kein Dienst). Eine Firewall-Änderung kann das nicht beheben: Ziel oder Probe im Prüfprofil prüfen";
    const out = en(`Ausgangstest nicht schlüssig: ${one}. Nichts wurde geändert.`);
    expect(out).toBe("Pre-test inconclusive: The probe “ok” expects an answer from 198.18.110.61:18081 after the change, but the destination already refuses the connection before it (closed port or no service). A firewall change cannot fix that: check the destination or the probe in the check profile. Nothing was changed.");
  });
  it("delete guarded: a firewall without a step", () => {
    expect(en("Die Regel ist auch auf fw2, fw3 bereitgestellt: dort läuft kein Schritt. Erst dort entfernen oder normal löschen"))
      .toBe("The rule is also deployed on fw2, fw3: no step runs there. Remove it there first or delete it normally");
  });
});
