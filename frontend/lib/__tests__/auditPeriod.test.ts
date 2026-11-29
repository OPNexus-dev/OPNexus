import { describe, expect, it } from "vitest";
import { AUDIT_KINDS, dateInputValue, dayBoundary } from "@/lib/audit";

describe("change report period helpers", () => {
  it("formats a date the way a date input holds it, in local time", () => {
    expect(dateInputValue(new Date(2026, 0, 5, 23, 59))).toBe("2026-01-05");
    expect(dateInputValue(new Date(2026, 10, 28, 0, 0))).toBe("2026-11-28");
  });

  it("turns a date into the start or end of that local day", () => {
    const start = new Date(dayBoundary("2026-11-28", "start"));
    const end = new Date(dayBoundary("2026-11-28", "end"));
    expect([start.getFullYear(), start.getMonth(), start.getDate(), start.getHours(), start.getMinutes()]).toEqual([2026, 10, 28, 0, 0]);
    expect([end.getFullYear(), end.getMonth(), end.getDate(), end.getHours(), end.getMinutes(), end.getSeconds()]).toEqual([2026, 10, 28, 23, 59, 59]);
    expect(end.getTime() - start.getTime()).toBeGreaterThan(23 * 3_600_000);
  });

  it("returns nothing for an empty or broken date", () => {
    expect(dayBoundary("", "start")).toBe("");
    expect(dayBoundary("28.11.2026", "start")).toBe("");
    expect(dayBoundary("2026-13-45", "end")).toBe("");
  });

  it("keeps the kinds list free of duplicates", () => {
    expect(new Set(AUDIT_KINDS).size).toBe(AUDIT_KINDS.length);
    expect(AUDIT_KINDS).toContain("rule");
  });
});
