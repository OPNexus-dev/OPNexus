import { describe, expect, it } from "vitest";
import { APPROVAL_AREAS, AREA_OF_KIND, NETWORK_KIND_AREA, areaOfNetworkKind, areasOfNetworkBatch } from "@/lib/approvalAreas";
import { KIND_FIELDS } from "@/lib/networkKinds";
import en from "@/lib/i18n/en.json";
import de from "@/lib/i18n/de.json";

// The tables behind the labels of the buttons (Q-1). scripts/check_approval_areas.py compares them with the server's; here the rest.
describe("the areas of the four-eyes duty", () => {
  it("has eight areas and every table entry names one of them", () => {
    expect(APPROVAL_AREAS).toHaveLength(8);
    for (const area of [...Object.values(AREA_OF_KIND), ...Object.values(NETWORK_KIND_AREA)]) expect(APPROVAL_AREAS).toContain(area);
  });

  it("knows every kind of network change the dialogs can send, and cron jobs, tunables and syslog are 'system'", () => {
    expect(Object.keys(NETWORK_KIND_AREA).sort()).toEqual(Object.keys(KIND_FIELDS).sort());
    for (const kind of ["tunable", "cron_job", "syslog_destination"]) expect(areaOfNetworkKind(kind)).toBe("system");
    for (const kind of ["vlan", "dns_host", "kea_subnet", "dhcrelay_relay"]) expect(areaOfNetworkKind(kind)).toBe("network");
  });

  it("an unknown kind has no area (the strict case), also in a batch, and an empty batch too", () => {
    expect(areaOfNetworkKind("mystery")).toBeUndefined();
    expect(areaOfNetworkKind("constructor")).toBeUndefined();
    expect(areaOfNetworkKind(undefined)).toBeUndefined();
    expect(areasOfNetworkBatch([{ kind: "dns_host" }, { kind: "mystery" }])).toEqual(["network", undefined]);
    expect(areasOfNetworkBatch([])).toEqual([undefined]);
  });

  it("every area has its name and its hint in both languages", () => {
    for (const catalog of [en, de]) {
      for (const area of APPROVAL_AREAS) {
        expect((catalog.approvals.settings.area as Record<string, string>)[area]).toBeTruthy();
        expect((catalog.approvals.settings.areaHint as Record<string, string>)[area]).toBeTruthy();
      }
    }
  });
});
