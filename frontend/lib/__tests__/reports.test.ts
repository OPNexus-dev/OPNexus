import { describe, expect, it } from "vitest";
import en from "@/lib/i18n/en.json";
import de from "@/lib/i18n/de.json";
import { emptySchedule, hourText, KNOWN_REASONS, parseRecipients, reasonKey, weekdayName, withCadence } from "@/lib/reports";

describe("the little logic of the report pages", () => {
  it("reads recipients one per line, comma or semicolon, lower case and without duplicates", () => {
    expect(parseRecipients("A@example.com\n b@example.org, a@example.com;;\n")).toEqual(["a@example.com", "b@example.org"]);
    expect(parseRecipients("  \n ")).toEqual([]);
  });

  it("keeps only the fields a rhythm needs when the cadence changes", () => {
    const weekly = emptySchedule("changes");
    expect(weekly).toMatchObject({ cadence: "weekly", weekday: 0, day_of_month: null, hour_utc: 6, enabled: true });
    expect(withCadence(weekly, "monthly")).toMatchObject({ cadence: "monthly", weekday: null, day_of_month: 1 });
    expect(withCadence({ ...weekly, cadence: "monthly", weekday: null, day_of_month: 15 }, "monthly").day_of_month).toBe(15);
    expect(withCadence(weekly, "daily")).toMatchObject({ weekday: null, day_of_month: null });
  });

  it("maps an unknown reason to the generic one", () => {
    expect(reasonKey("creator_no_permission")).toBe("creator_no_permission");
    expect(reasonKey("something_new")).toBe("send_failed");
    expect(reasonKey(null)).toBe("send_failed");
  });

  it("names the weekday in the language of the page, Monday first, and writes the hour in UTC", () => {
    expect(weekdayName("en-GB", 0)).toBe("Monday");
    expect(weekdayName("de-DE", 6)).toBe("Sonntag");
    expect(hourText(6)).toBe("06:00 UTC");
  });

  it("has a sentence for every reason in both languages", () => {
    for (const code of KNOWN_REASONS) {
      expect((en.reports.reason as Record<string, string>)[code]).toBeTruthy();
      expect((de.reports.reason as Record<string, string>)[code]).toBeTruthy();
    }
  });
});
