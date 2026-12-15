import { describe, expect, it } from "vitest";
import { canPlan, checklistKeys, isWarningNote, noDhcpInterfaces, overrideApplies, overrideFields, planIsStale, selectionFor, skipReasonKey, skippedByReason, MigrationInterface, MigrationItem, MigrationReport, needsAttention, percentSettled, sortedReasons, subjectText, visibleItems } from "@/lib/dhcpMigration";

const item = (over: Partial<MigrationItem>): MigrationItem => ({
  id: "lan/range/range", interface: "lan", category: "range", source: "range", verdict: "direct", reason: "", hints: [], params: {}, targets: [], depends_on: [], subject: null, ...over,
});
const iface = (items: MigrationItem[]): MigrationInterface => ({
  key: "lan", label: "LAN", enabled: true, network: "192.0.2.0/24", address: "192.0.2.1", vips: [], no_dhcp: "", items, counts: {},
  staticmaps: { total: 0, in_pool: 0, without_ip: 0, with_own_options: 0, with_client_id: 0, mac_on_other_interface: 0 },
});
const report = (summary: Record<string, number>, reasons: Record<string, number> = {}): MigrationReport => ({
  target: "kea", interfaces: [], summary, categories: {}, reasons, todo: [], todo_total: 0, notes: [], details_hidden: false, values_hidden: false,
  stats: { interfaces: 0, interfaces_no_dhcp: 0, enabled_interfaces: 0, interfaces_without_ipv4: 0, ranges: 0, pools: 0, staticmaps: 0, staticmaps_skipped: 0, staticmaps_in_pool: 0, staticmaps_without_ip: 0,
           staticmaps_with_own_options: 0, staticmaps_with_client_id: 0, macs_on_several_interfaces: 0, failover_interfaces: 0, ddns_interfaces: 0 },
});

describe("needsAttention and visibleItems", () => {
  it("adapted, manual and conflict need a person; direct and not needed do not", () => {
    expect((["direct", "adapted", "manual", "conflict", "not_needed"] as const).map((v) => needsAttention(item({ verdict: v })))).toEqual([false, true, true, true, false]);
  });

  it("the table shows all items or only those that need attention, in the order of the server", () => {
    const rows = [item({ id: "a", verdict: "direct" }), item({ id: "b", verdict: "manual" }), item({ id: "c", verdict: "not_needed" }), item({ id: "d", verdict: "conflict" })];
    expect(visibleItems(iface(rows), false).map((i) => i.id)).toEqual(["a", "b", "c", "d"]);
    expect(visibleItems(iface(rows), true).map((i) => i.id)).toEqual(["b", "d"]);
  });
});

describe("sortedReasons", () => {
  it("the most frequent first, equal counts by code", () => {
    expect(sortedReasons(report({}, { b_code: 2, a_code: 2, z_code: 5 }))).toEqual([["z_code", 5], ["a_code", 2], ["b_code", 2]]);
  });
});

describe("subjectText", () => {
  it("names a static assignment for a caller who may see it", () => {
    const subject = { mac: "00:00:5e:00:53:01", client_id: "", address: "192.0.2.50", hostname: "host-a" };
    expect(subjectText(item({ subject }))).toBe("00:00:5e:00:53:01  192.0.2.50  host-a");
    expect(subjectText(item({ subject: { ...subject, mac: "", client_id: "01:00:00:5e:00:53:01", hostname: "" } }))).toBe("01:00:00:5e:00:53:01  192.0.2.50");
  });
  it("is empty for an item without a subject (the report came without the details)", () => {
    expect(subjectText(item({}))).toBe("");
  });
});

describe("percentSettled", () => {
  it("counts direct and not needed as settled", () => {
    expect(percentSettled(report({ direct: 6, not_needed: 2, adapted: 1, manual: 1 }))).toBe(80);
  });
  it("an empty report needs nothing", () => {
    expect(percentSettled(report({}))).toBe(100);
  });
});

describe("isWarningNote", () => {
  it("the notes about missing checks and cut lists are warnings, the others information", () => {
    expect(["isc_eol", "dnsmasq_no_lease_sync", "conflicts_not_checked", "assignments_truncated", "source_truncated", "isc_other_interfaces", "kea_options_unrequested"].map(isWarningNote))
      .toEqual([false, false, true, true, true, true, false]);
  });
});

describe("checklistKeys", () => {
  it("has eight steps for every kind of firewall", () => {
    for (const pair of [true, false]) for (const target of ["kea", "dnsmasq"] as const) expect(checklistKeys(pair, target)).toHaveLength(8);
  });
  it("names a pair, the target and a single firewall in the steps that differ", () => {
    // Kea: the objects can be created from the report, and the switch-on says to save the settings first
    expect(checklistKeys(false, "kea")).toEqual(["backup_single", "create_single_kea", "lease_time", "isc_off", "service_on_kea", "check_single", "way_back", "remove_isc"]);
    expect(checklistKeys(false, "dnsmasq")).toEqual(["backup_single", "create_single", "lease_time", "isc_off", "service_on", "check_single", "way_back", "remove_isc"]);
    expect(checklistKeys(true, "kea")).toEqual(["backup_pair", "create_pair_kea", "lease_time", "isc_off", "service_on_kea", "check_pair_kea", "way_back", "remove_isc"]);
    expect(checklistKeys(true, "dnsmasq")).toEqual(["backup_pair", "create_pair_dnsmasq", "lease_time", "isc_off", "service_on", "check_pair_dnsmasq", "way_back", "remove_isc"]);
  });
});

describe("selectionFor (stage 2)", () => {
  const tgt = [{ kind: "kea_subnet", ref: "s", fields: {}, refs: {} }] as unknown as MigrationItem["targets"];
  const items = [
    item({ id: "lan/network/subnet", category: "network", verdict: "direct", targets: tgt }),
    item({ id: "lan/range/range", category: "range", verdict: "adapted", targets: tgt }),
    item({ id: "lan/gateway/gateway", category: "option", verdict: "manual", targets: tgt }),
    item({ id: "lan/x/x", category: "option", verdict: "direct", targets: [] }),
    item({ id: "lan/staticmap/1", category: "staticmap", verdict: "direct", targets: tgt, params: { n: 1 } }),
    item({ id: "lan/staticmap/2", category: "staticmap", verdict: "manual", reason: "reservation_without_ip", targets: [], params: { n: 2 } }),
    item({ id: "lan/staticmap_option/2", category: "staticmap_option", verdict: "manual", reason: "reservation_without_ip", targets: [], params: { n: 2 } }),
    item({ id: "lan/conflict", category: "staticmap", verdict: "conflict", targets: tgt, params: { n: 3 } }),
  ];
  const lan = iface(items);
  it("takes only what moves and has something to create, never conflict or manual (an assignment without an address is manual, with its options)", () => {
    expect(selectionFor(lan, { subnet: true, reservations: true })).toEqual(["lan/network/subnet", "lan/range/range", "lan/staticmap/1"]);
  });
  it("the groups are independent", () => {
    expect(selectionFor(lan, { subnet: false, reservations: true })).toEqual(["lan/staticmap/1"]);
    expect(selectionFor(lan, { subnet: true, reservations: false })).toEqual(["lan/network/subnet", "lan/range/range"]);
    expect(selectionFor(lan, { subnet: false, reservations: false })).toEqual([]);
  });
});

describe("the helpers of the batch plan", () => {
  it("a plan is stale from the moment its age reaches the validity", () => {
    expect(planIsStale(1000, 300, 1000 + 299_999)).toBe(false);
    expect(planIsStale(1000, 300, 1000 + 300_000)).toBe(true);
  });
  it("only an interface that is on and has a network can be planned", () => {
    expect(canPlan({ ...iface([]), enabled: true, network: "192.0.2.0/24" })).toBe(true);
    expect(canPlan({ ...iface([]), enabled: false })).toBe(false);
    expect(canPlan({ ...iface([]), network: "" })).toBe(false);
  });
  it("the reasons of the plan have their own texts, the others are the reasons of the report", () => {
    expect(skipReasonKey("not_selected")).toBe("dhcp.migration.skip.not_selected");
    expect(skipReasonKey("client_id_unverified")).toBe("dhcp.migration.reason.client_id_unverified");
  });
  it("counts the skipped elements by reason, the most frequent first", () => {
    const sk = (reason: string) => ({ id: reason, category: "x", source: "x", verdict: "manual" as const, reason });
    expect(skippedByReason({ skipped: [sk("b"), sk("a"), sk("b"), sk("c"), sk("a")] })).toEqual([["a", 2], ["b", 2], ["c", 1]]);
  });
});


describe("1.45 H5", () => {
  const sub = (hints: string[] = [], verdict: MigrationItem["verdict"] = "direct") => ({ id: "lan/network/subnet", interface: "lan", category: "network", source: "subnet", verdict, reason: "", hints, params: {}, targets: [], depends_on: [], subject: null }) as MigrationItem;
  const vip = { address: "192.0.2.2", mode: "carp", vhid: "10" };

  it("an interface without DHCP after the move cannot be planned and is listed", () => {
    expect(canPlan({ ...iface([]), no_dhcp: "interface_down" })).toBe(false);
    expect(noDhcpInterfaces({ interfaces: [iface([]), { ...iface([]), key: "opt1", no_dhcp: "interface_off" }] } as MigrationReport).map((i) => i.key)).toEqual(["opt1"]);
    expect(isWarningNote("no_dhcp_after")).toBe(true);
  });

  it("the virtual IP is offered only with a virtual IP, a subnet that is created and a value that is the interface address", () => {
    expect(overrideApplies({ ...iface([sub(["autocollect_filled_on_save"])]), vips: [] }, "dns")).toBe(false);
    expect(overrideApplies({ ...iface([sub(["autocollect_filled_on_save"])]), vips: [vip] }, "dns")).toBe(true);
    expect(overrideApplies({ ...iface([sub(["autocollect_filled_on_save"], "conflict")]), vips: [vip] }, "gateway")).toBe(false);
    expect(overrideApplies({ ...iface([sub(["autocollect_off"])]), vips: [vip] }, "dns")).toBe(false);
    const own = { id: "lan/option/dnsserver", interface: "lan", category: "option", source: "dnsserver", verdict: "adapted", reason: "dns_default_interface", hints: [], params: {}, targets: [], depends_on: [], subject: null } as MigrationItem;
    expect(overrideApplies({ ...iface([sub(["autocollect_off"]), own]), vips: [vip] }, "dns")).toBe(true);
    expect(overrideApplies({ ...iface([sub(["autocollect_off"]), own]), vips: [vip] }, "gateway")).toBe(false);
  });

  it("only a choice that applies goes into the request", () => {
    const i = { ...iface([sub(["autocollect_filled_on_save"])]), vips: [vip] };
    expect(overrideFields(i, "", "")).toEqual({});
    expect(overrideFields(i, "192.0.2.2", "")).toEqual({ dns_override: { lan: "192.0.2.2" } });
    expect(overrideFields({ ...i, vips: [] }, "192.0.2.2", "192.0.2.2")).toEqual({});
  });
});
