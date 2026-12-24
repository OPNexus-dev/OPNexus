import { describe, expect, it } from "vitest";
import de from "@/lib/i18n/de.json";
import en from "@/lib/i18n/en.json";
import { alarmMarks, canMute, DEFAULT_MUTE_HOURS, MUTE_HOURS, localizeTimes, whenText } from "@/lib/alarms";
import { HEALTH_PROBLEM_TYPES } from "@/lib/dashboardProblems";

describe("what is marked on an alarm", () => {
  it("shows an acknowledgement and a running mute, and nothing for a plain alarm", () => {
    expect(alarmMarks({ acknowledged_at: null, muted_until: null, mutable: true })).toEqual({ acknowledged: false, mutedUntil: null });
    expect(alarmMarks({ acknowledged_at: "2026-12-16T10:00:00Z", muted_until: "2026-12-16T12:00:00Z", mutable: true }))
      .toEqual({ acknowledged: true, mutedUntil: "2026-12-16T12:00:00Z" });
  });
  it("never claims a mute for an alarm that no mute holds back", () => {
    expect(alarmMarks({ muted_until: "2026-12-16T12:00:00Z", mutable: false }).mutedUntil).toBeNull();
  });
  it("offers muting only for an alarm that names a firewall and may be muted", () => {
    expect(canMute({ host_id: "h1", mutable: true })).toBe(true);
    expect(canMute({ host_id: "h1" })).toBe(true);
    expect(canMute({ host_id: null, mutable: true })).toBe(false);
    expect(canMute({ host_id: "h1", mutable: false })).toBe(false);
  });
});

describe("the durations of a mute", () => {
  it("stay within the seven days the server allows, and the default is one of them", () => {
    expect(Math.max(...MUTE_HOURS)).toBe(168);
    expect(Math.min(...MUTE_HOURS)).toBeGreaterThanOrEqual(1);
    expect(MUTE_HOURS).toContain(DEFAULT_MUTE_HOURS);
  });
  it("have a text in both languages", () => {
    for (const c of [de, en]) for (const h of MUTE_HOURS) expect((c.alarms.hours as Record<string, string>)[String(h)], `hours ${h}`).toBeTruthy();
  });
  it("name every alarm type the dashboard shows and every one that can be muted on the firewall page", () => {
    for (const c of [de, en]) for (const type of [...HEALTH_PROBLEM_TYPES, "revert_failed", "carp_split_brain", "approvals_disabled"]) {
      expect((c.alarms.type as Record<string, string>)[type], `type ${type}`).toBeTruthy();
    }
  });
});

describe("whenText", () => {
  it("writes a local date and time and leaves a broken value as it is", () => {
    expect(whenText("2026-12-16T10:30:00Z", "en-GB")).toMatch(/16\/12\/2026|16\/12\/26/);
    expect(whenText("not a date", "en-GB")).toBe("not a date");
  });
  it("writes the time values of a server sentence for the reader and leaves the rest alone (F-L1)", () => {
    const iso = "2026-12-17T22:50:00+00:00";
    expect(localizeTimes(`Automatic switch-back time: ${iso}`, "en-GB")).toBe(`Automatic switch-back time: ${whenText(iso, "en-GB")}`);
    expect(localizeTimes(`from ${iso} to 2026-12-18T01:00:00Z`, "de-DE")).toBe(`from ${whenText(iso, "de-DE")} to ${whenText("2026-12-18T01:00:00Z", "de-DE")}`);
    expect(localizeTimes("no time here, 17.12. 22:50", "en-GB")).toBe("no time here, 17.12. 22:50");
  });
});
