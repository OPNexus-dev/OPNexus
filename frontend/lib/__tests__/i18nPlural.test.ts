import { describe, expect, it } from "vitest";
import de from "@/lib/i18n/de.json";
import en from "@/lib/i18n/en.json";
import { pluralForm, translate, translateCount, type Language } from "@/lib/i18n";

const DE: Language = "de";
const EN: Language = "en";

// 1.45 rc2, F-E: "1 Zeilen", "1 Änderungen". A text may hold `{n, plural, one {# row} other {# rows}}`.
describe("plural in a catalog text", () => {
  const counts = (rows: number, change: number, error: number) => ({ rows, new: 0, change, same: 0, error });
  it("batch summary: one is singular, everything else plural (German)", () => {
    expect(translate(DE, "network.batch.summary", counts(1, 1, 1))).toBe("1 Zeile: 0 neu, 1 Änderung, 0 unverändert, 1 mit Fehler");
    expect(translate(DE, "network.batch.summary", counts(3, 0, 2))).toBe("3 Zeilen: 0 neu, 0 Änderungen, 0 unverändert, 2 mit Fehlern");
  });
  it("batch summary (English)", () => {
    expect(translate(EN, "network.batch.summary", counts(1, 1, 1))).toBe("1 row: 0 new, 1 change, 0 unchanged, 1 with an error");
    expect(translate(EN, "network.batch.summary", counts(2, 2, 0))).toBe("2 rows: 0 new, 2 changes, 0 unchanged, 0 with errors");
  });
  it("the list of rows names the row(s) with the right noun, also as a string count", () => {
    expect(translate(DE, "network.batch.rows", { n: "1", rows: "1" })).toBe("Zeile 1");
    expect(translate(DE, "network.batch.rows", { n: 2, rows: "1, 3" })).toBe("Zeilen 1, 3");
    expect(translate(EN, "network.batch.lines", { n: 1, rows: "5" })).toBe("line 5");
    expect(translate(EN, "network.batch.lines", { n: 2, rows: "5, 9" })).toBe("lines 5, 9");
  });
  it("the CSV summary and the approval line", () => {
    expect(translate(DE, "network.csv.summary", counts(1, 1, 0))).toBe("1 Zeile: 0 neu, 1 Änderung, 0 unverändert, 0 mit Fehlern");
    expect(translate(EN, "approvals.summary.network.batch_execute", { name: "fw", count: 1, risks: 1 })).toBe("Batch change on fw (1 row, 1 risk to confirm)");
    expect(translate(DE, "approvals.summary.network.batch_execute", { name: "fw", count: 12, risks: 0 })).toBe("Sammeländerung auf fw (12 Zeilen, 0 Risiken zu bestätigen)");
  });
  it("a plural whose count is not given stays as it is (never a half-empty text)", () => {
    expect(translate(EN, "network.batch.rows", { rows: "1" })).toContain("{n, plural");
  });
});

// 1.46: tn(key, n, params) = translateCount; the form comes from Intl.PluralRules, the verb is part of the form.
describe("tn: a text with a count in the right form", () => {
  it("English and German: 1 is singular, 0 and 2 are plural", () => {
    expect(translateCount(EN, "dashboard.driftLine", 1, { cluster: "ha" })).toBe("ha: 1 rule drifts between the nodes");
    expect(translateCount(EN, "dashboard.driftLine", 2, { cluster: "ha" })).toBe("ha: 2 rules drift between the nodes");
    expect(translateCount(EN, "dashboard.driftLine", 0, { cluster: "ha" })).toBe("ha: 0 rules drift between the nodes");
    expect(translateCount(DE, "dashboard.driftLine", 1, { cluster: "ha" })).toBe("ha: 1 Regel driftet zwischen den Knoten");
    expect(translateCount(DE, "dashboard.driftLine", 5, { cluster: "ha" })).toBe("ha: 5 Regeln driften zwischen den Knoten");
  });
  it("the count fills {n} and {count} and further params come along", () => {
    expect(translateCount(DE, "rules.bulk.title", 1)).toBe("1 Regel ausrollen");
    expect(translateCount(EN, "rules.bulk.title", 12)).toBe("Deploy 12 rules");
    expect(translateCount(DE, "variables.missing", 1)).toBe("1 Wert fehlt");
    expect(translateCount(DE, "variables.missing", 3)).toBe("3 Werte fehlen");
    expect(translateCount(EN, "audit.batchRows", 1)).toBe("1 row");
    expect(translateCount(DE, "audit.batchRows", 3)).toBe("3 Zeilen");
  });
  it("pluralForm follows Intl.PluralRules and treats odd counts as plural", () => {
    expect(pluralForm(EN, 1)).toBe("one");
    expect(pluralForm(DE, 1)).toBe("one");
    expect(pluralForm(EN, 0)).toBe("other");
    expect(pluralForm(DE, 1.5)).toBe("other");
    expect(pluralForm(EN, Number.NaN)).toBe("other");
  });
  it("a text with two counts decides each by itself", () => {
    expect(translate(EN, "errors.ROLE_IN_USE", { accounts: 1, sso_groups: 2 })).toContain("1 account and 2 SSO groups");
    expect(translate(DE, "errors.ROLE_IN_USE", { accounts: 2, sso_groups: 1 })).toContain("2 Konten und 1 SSO-Gruppe");
  });
  it("security and network checks read right for one and for many", () => {
    expect(translate(EN, "security.checks.rules_duplicate.fail", { count: 1 })).toBe("1 rule is identical to an earlier one.");
    expect(translate(EN, "security.checks.rules_duplicate.fail", { count: 4 })).toBe("4 rules are identical to an earlier one.");
    expect(translate(DE, "security.checks.rules_documented.fail", { count: 1 })).toBe("1 aktive Regel hat keine Beschreibung.");
    expect(translate(DE, "network.dhcp.checks.nWarning", { n: 1 })).toBe("1 Warnung");
    expect(translate(DE, "network.dhcp.checks.nWarning", { n: 2 })).toBe("2 Warnungen");
    expect(translate(EN, "backupSettings.everyHours", { n: 1 })).toBe("every hour");
    expect(translate(DE, "backupSettings.everyHours", { n: 6 })).toBe("alle 6 Stunden");
  });
});

// The pseudo plurals "Regel(n)" / "rule(s)" were replaced by real forms; the list of what stays (labels of a kind of value, not a count) is short and fixed.
describe("the catalogs hold no '(n)' pseudo plural any more", () => {
  const flat = (node: Record<string, unknown>, prefix = ""): [string, string][] =>
    Object.entries(node).flatMap(([k, v]) => (typeof v === "string" ? [[`${prefix}${k}`, v] as [string, string]] : flat(v as Record<string, unknown>, `${prefix}${k}.`)));
  const LABELS = new Set(["aliases.type.host", "aliases.type.network", "aliases.type.port", "aliases.type.mac", "aliases.type.asn", "network.field.ip", "network.field.hwaddr"]);
  for (const [name, catalog] of [["en", en], ["de", de]] as const) {
    it(`${name}: none outside the labels of a value kind`, () => {
      const left = flat(catalog as Record<string, unknown>).filter(([k, v]) => /\w\((n|en|e|s|er|ren)\)/.test(v) && !LABELS.has(k) && !/https?\(s\)|http\(s\)/.test(v));
      expect(left).toEqual([]);
    });
  }
  it("every plural text gives a text without leftovers for 0, 1 and 2", () => {
    for (const language of ["en", "de"] as const) {
      for (const [key, value] of flat((language === "en" ? en : de) as Record<string, unknown>)) {
        const names = [...value.matchAll(/\{(\w+), plural, one/g)].map((m) => m[1]);
        if (!names.length) continue;
        for (const n of [0, 1, 2]) {
          const text = translate(language, key, Object.fromEntries(names.map((name) => [name, n])));
          expect(text, `${language} ${key} n=${n}`).not.toMatch(/plural|#/);
        }
      }
    }
  });
});
