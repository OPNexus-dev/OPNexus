import { describe, expect, it } from "vitest";
import { CSV_MAX_BYTES, CsvRow, bytesToBase64, csvRowErrorText, errorLines, fileProblem, isPersonal } from "@/lib/networkCsv";
import { groupWhere, rowSummary } from "@/lib/networkBatch";
import { translateReasonParams } from "@/lib/i18n";

const t = (key: string, params?: Record<string, string>) => (key.startsWith("network.csv.rowError.known") || key.startsWith("network.field.") ? `${key}|${Object.values(params ?? {}).join("|")}` : key);
const row = (line: number, verdict: CsvRow["verdict"]): CsvRow => ({ line, verdict, label: "x", uuid: null, values: {}, changes: [], error: null });

describe("networkCsv helpers", () => {
  it("turns bytes into base64 the server reads back, also for a file larger than one chunk", () => {
    const bytes = new Uint8Array(0x8000 * 2 + 5).map((_, i) => (i * 7) % 256);
    const back = Uint8Array.from(atob(bytesToBase64(bytes)), (c) => c.charCodeAt(0));
    expect(back.length).toBe(bytes.length);
    expect(back.every((b, i) => b === bytes[i])).toBe(true);
    expect(bytesToBase64(new TextEncoder().encode("Büro"))).toBe("QsO8cm8=");
  });

  it("refuses a file that is empty or over 256 KiB before it is sent", () => {
    expect(fileProblem(0)).toBe("empty");
    expect(fileProblem(1)).toBeNull();
    expect(fileProblem(CSV_MAX_BYTES)).toBeNull();
    expect(fileProblem(CSV_MAX_BYTES + 1)).toBe("too_large");
  });

  it("names the field of the column in a row error and falls back to the bare code for an unknown one", () => {
    expect(csvRowErrorText(t, { code: "known_x", params: { column: "hw_address" } })).toBe("network.csv.rowError.known_x|network.field.hw_address|");
    expect(csvRowErrorText(t, { code: "nonsense", params: {} })).toBe("network.csv.rowError.unknown");
  });

  it("lists the lines with errors, at most eight, with a mark when there are more", () => {
    const rows = Array.from({ length: 10 }, (_, i) => row(i + 2, i % 2 ? "error" : "new"));
    expect(errorLines(rows)).toBe("3, 5, 7, 9, 11");
    expect(errorLines(Array.from({ length: 12 }, (_, i) => row(i + 2, "error")))).toBe("2, 3, 4, 5, 6, 7, 8, 9 …");
    expect(errorLines([row(2, "new")])).toBe("");
  });

  it("knows which kinds hold device data", () => {
    expect(["kea_reservation", "dhcp_host", "isc_staticmap"].every((k) => isPersonal(k as never))).toBe(true);
    expect(isPersonal("dns_host")).toBe(false);
  });

  it("names the rows of a batch by the line of the file when it is given the lines", () => {
    const words = (key: string, p?: Record<string, string>) => `${key} ${p?.rows ?? ""}`;
    expect(groupWhere(words, { rows: [0, 2] })).toBe("network.batch.rows 1, 3");
    expect(groupWhere(words, { rows: [0, 2] }, [5, 6, 9])).toBe("network.batch.lines 5, 9");
    expect(groupWhere(words, { rows: [] }, [5])).toBe("network.batch.noRows ");
  });

  it("leaves the empty parts of a header error out with their label, like the server does", () => {
    const only = translateReasonParams("en", "CSV_INVALID", { reason: "header", missing: "hostname, rr" });
    expect(only?.reason).toContain("Missing: hostname, rr");
    expect(only?.reason).not.toMatch(/Unknown|Twice|\{/);
    const two = translateReasonParams("en", "CSV_INVALID", { reason: "header", unknown: "color", duplicate: "ttl" });
    expect(two?.reason).toContain("Unknown: color");
    expect(two?.reason).toContain("Twice: ttl");
    expect(two?.reason).not.toContain("Missing");
    expect(translateReasonParams("de", "CSV_INVALID", { reason: "header", missing: "rr" })?.reason).not.toMatch(/Unbekannt|Doppelt|\{/);
  });

  it("names a field that a change empties, not with the dash of \"was empty\"", () => {
    const field = (f: string) => f;
    const change = { field: "description", before: "old", after: "" };
    expect(rowSummary({ action: "set", changes: [change], labels: {}, ref: null }, field, "(cleared)")).toBe("description=(cleared)");
    expect(rowSummary({ action: "del", changes: [{ field: "description", before: "", after: null }], labels: {}, ref: null }, field, "(cleared)")).toBe("description=–");
  });
});
