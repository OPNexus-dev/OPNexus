import { describe, expect, it } from "vitest";
import { translate, translateServerText, type TranslationParams } from "@/lib/i18n";
import { reviewValue, wordText } from "@/lib/reviewValue";
import { natFieldLabel } from "@/lib/natReview";
import { pendingRules, rolledBackRules } from "@/lib/rollbackNotice";
import { deploymentsOf, takenBackAutomatically } from "@/lib/approvalView";
import en from "@/lib/i18n/en.json";
import de from "@/lib/i18n/de.json";

const inLanguage = (language: "en" | "de") => (key: string, params?: TranslationParams) => translate(language, key, params);
const tEn = inLanguage("en");
const tDe = inLanguage("de");

describe("RV19 F-U2: the CARP refusal names the node and the kind of job", () => {
  const check = "Auf fw-b läuft gerade eine Update-Suche; kurz warten und dann erneut versuchen.";
  const job = "Auf fw-b läuft ein Firmware-Auftrag; warten, bis er beendet ist, und dann erneut versuchen.";
  const unknown = "Der Firmware-Zustand von fw-b ist unbekannt; gleich noch einmal versuchen.";
  it("each sentence reads in English with the node in it", () => {
    expect(translateServerText("en", check)).toBe("An update check is running on fw-b; wait a moment and try again.");
    expect(translateServerText("en", job)).toBe("A firmware job is running on fw-b; wait until it has finished, then try again.");
    expect(translateServerText("en", unknown)).toBe("The firmware state of fw-b is unknown; try again in a moment.");
  });
  it("several blockers joined into one reason are translated sentence by sentence", () => {
    expect(translateServerText("en", `${check} ${job}`)).toBe("An update check is running on fw-b; wait a moment and try again. A firmware job is running on fw-b; wait until it has finished, then try again.");
    expect(translateServerText("en", `Kein erreichbarer CARP-BACKUP als Übernahmeziel bestätigt. ${check}`)).toContain("An update check is running on fw-b");
  });
  it("German stays as written", () => {
    expect(translateServerText("de", check)).toBe(check);
  });
});

describe("RV19: the words of a rule in the review tables", () => {
  const cases: Array<[string, string, string, string]> = [
    ["action", "block", "Block", "Blockieren"], ["action", "pass", "Allow", "Erlauben"], ["action", "reject", "Reject", "Ablehnen"],
    ["direction", "in", "Incoming", "Eingehend"], ["direction", "out", "Outgoing", "Ausgehend"],
    ["placement", "top", "At the top", "Ganz oben"], ["placement", "end", "At the end", "Am Ende"],
    ["ipprotocol", "inet", "IPv4", "IPv4"], ["ipprotocol", "inet6", "IPv6", "IPv6"], ["ipprotocol", "inet46", "IPv4 and IPv6", "IPv4 und IPv6"],
  ];
  for (const [field, value, english, german] of cases) {
    it(`${field} ${value}`, () => {
      expect(reviewValue(tEn, field, value, value)).toBe(english);
      expect(reviewValue(tDe, field, value, value)).toBe(german);
    });
  }
  it("a dotted name counts by its last part, an unknown word or another field stays as it is", () => {
    expect(wordText(tEn, "child.action", "block")).toBe("Block");
    expect(reviewValue(tEn, "action", "drop", "drop")).toBe("drop");
    expect(reviewValue(tEn, "descr", "block", "block")).toBe("block");
    expect(reviewValue(tEn, "source_net", "any", "any")).toBe("any");
  });
  it("the labels of the approver table are the words of the review dialogs, not the firewall's keys", () => {
    for (const field of ["enabled", "ipprotocol", "source_net", "destination_net", "placement", "direction", "action", "quick", "log"]) {
      expect(natFieldLabel(tEn, field), field).not.toBe(field);
      expect(natFieldLabel(tDe, field), field).not.toBe(field);
    }
    expect(natFieldLabel(tEn, "ipprotocol")).toBe("IP version");
    expect(natFieldLabel(tDe, "placement")).toBe(de.fields.placement);
  });
});

describe("RV19: after the automatic revert", () => {
  const dep = (status: string) => ({ host_id: "h", host_name: "fw", status, revert_deadline: null });
  it("a request whose firewalls were all taken back is no longer 'rolled out'; one that still waits is not 'taken back' yet", () => {
    const of = (...s: string[]) => deploymentsOf({ summary: { deployments: s.map(dep) } });
    expect(takenBackAutomatically(of("reverted"))).toBe(true);
    expect(takenBackAutomatically(of("reverted", "success"))).toBe(true);
    expect(takenBackAutomatically(of("reverted", "pending"))).toBe(false);
    expect(takenBackAutomatically(of("success"))).toBe(false);
    expect(takenBackAutomatically(of())).toBe(false);
  });
  it("the words exist in both languages and the result text is final, not 'is being taken back'", () => {
    expect(en.approvals.status.takenBack).toBe("Taken back automatically");
    expect(de.approvals.status.takenBack).toBe("Automatisch zurückgenommen");
    expect(en.approvals.result.takenBack).not.toMatch(/is being/);
    expect(de.approvals.result.takenBack).not.toMatch(/wird zurück/);
  });
});

describe("RV19: the roll-back notice is the same for every object kind", () => {
  it("names the object by what the caller says, from the second list on", () => {
    const alias = (status: string | null) => [{ id: "a1", name: "web_servers", deployments: status ? [{ host_id: "h1", host_name: "fw-1", status }] : [] }];
    const before = pendingRules(alias("pending"), (a) => a.name);
    expect(rolledBackRules(before, alias(null))).toEqual([{ description: "web_servers", hosts: ["fw-1"] }]);     // the row is gone
    expect(rolledBackRules(before, alias("reverted"))).toEqual([{ description: "web_servers", hosts: ["fw-1"] }]);
    expect(rolledBackRules(before, alias("success"))).toEqual([]);                                              // confirmed
    expect(rolledBackRules(before, alias("pending"))).toEqual([]);
  });
});

describe("RV19: texts", () => {
  it("the German test refusal agrees in gender and number", () => {
    const text = de.settings.notify.testReason.needs_secret;
    expect(text).not.toContain("gib ihn");
    expect(text).toContain("gib das Passwort oder den Schlüssel");
  });
  it("the approval footer says only what is true for a request", () => {
    expect(en.approvals.pushShort).toMatch(/changes nothing/);
    expect(en.approvals.pushShort).not.toMatch(/time limit/);
    expect(de.approvals.pushShort).toMatch(/ändert nichts/);
  });
  it("the sender refusal says what a sender looks like, in both languages", () => {
    expect(en.errors.NOTIFICATION_SENDER_INVALID).toContain("ops@example.com");
    expect(de.errors.NOTIFICATION_SENDER_INVALID).toContain("ops@example.com");
  });
  it("Re-establish order says that the firewall may renumber its other rules", () => {
    expect(en.ph.reassertTitle).toMatch(/renumber/);
    expect(de.ph.reassertTitle).toMatch(/Sequenznummern/);
  });
});
