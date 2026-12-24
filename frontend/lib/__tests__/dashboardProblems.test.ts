import { describe, expect, it } from "vitest";
import de from "@/lib/i18n/de.json";
import en from "@/lib/i18n/en.json";
import { HEALTH_PROBLEM_TYPES, keaHaPartnerLink } from "@/lib/dashboardProblems";

// 1.45 rc2, F-B: the alarm "kea_ha_partner" was in the problem list and the channels, but the dashboard filtered it out.
describe("the alarm types of the dashboard", () => {
  it("include the Kea HA partner alarm, once", () => {
    expect(HEALTH_PROBLEM_TYPES).toContain("kea_ha_partner");
    expect(new Set(HEALTH_PROBLEM_TYPES).size).toBe(HEALTH_PROBLEM_TYPES.length);
  });
  it("lead to the DHCP page of the firewall", () => {
    expect(keaHaPartnerLink("0b3c")).toBe("/network/dhcp/ha?host=0b3c");
    expect(keaHaPartnerLink(undefined)).toBe("/network/dhcp/ha?host=");
  });
  it("have a line and a badge text in both languages", () => {
    for (const c of [de, en]) {
      expect(c.dashboard.keaHaLine).toContain("{minutes}");
      expect(c.dashboard.alert.kea_ha).toBeTruthy();
    }
  });
});
