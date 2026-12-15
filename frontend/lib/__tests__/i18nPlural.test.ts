import { describe, expect, it } from "vitest";
import { translate, type Language } from "@/lib/i18n";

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
