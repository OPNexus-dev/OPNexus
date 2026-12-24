import { describe, expect, it } from "vitest";
import { FleetHost, FleetRow, clusterSpans, differsAmong, hostFilterOptions, hostMatches, isStale, orderHosts, sortRows, visibleRows } from "@/lib/fleetSettings";

const host = (id: string, name: string, cluster: string | null = null, groups: string[] = []): FleetHost => ({ id, name, cluster, groups, backup: { state: "ok", at: "2026-12-19T10:00:00+00:00" } });
const row = (key: string, over: Partial<FleetRow> = {}): FleetRow => ({
  key, area: "system", kind: "setting", type: "text", name: null, note: null, compare: true, cells: {}, differs: false, baseline: null, tie: false, deviating: [], reference: false, ...over,
});

describe("the firewall columns", () => {
  const hosts = [host("1", "z-single"), host("2", "b-node", "pair-b"), host("3", "a-single"), host("4", "a-node", "pair-b"), host("5", "c-node", "pair-a")];
  it("puts the nodes of a pair next to each other, pairs first, the others after them", () => {
    expect(orderHosts(hosts).map((h) => h.name)).toEqual(["c-node", "a-node", "b-node", "a-single", "z-single"]);
  });
  it("makes one header cell per pair and one for the firewalls without a pair", () => {
    expect(clusterSpans(orderHosts(hosts))).toEqual([{ cluster: "pair-a", count: 1 }, { cluster: "pair-b", count: 2 }, { cluster: null, count: 2 }]);
  });
  it("filters by pair or by group", () => {
    const grouped = [host("1", "a", "p", ["Branches"]), host("2", "b", null, ["Branches", "Lab"]), host("3", "c")];
    expect(hostFilterOptions(grouped)).toEqual([{ value: "c:p", kind: "cluster", name: "p" }, { value: "g:Branches", kind: "group", name: "Branches" }, { value: "g:Lab", kind: "group", name: "Lab" }]);
    expect(grouped.filter((h) => hostMatches(h, "g:Branches")).map((h) => h.name)).toEqual(["a", "b"]);
    expect(grouped.filter((h) => hostMatches(h, "c:p")).map((h) => h.name)).toEqual(["a"]);
    expect(grouped.filter((h) => hostMatches(h, "")).length).toBe(3);
  });
});

describe("the rows", () => {
  const rows = [
    row("system.dns", { cells: { a: "x", b: "x" } }),
    row("system.timezone", { cells: { a: "UTC", b: "CET" }, differs: true, deviating: ["b"] }),
    row("tunable:kern.x", { area: "tunables", kind: "tunable", name: "kern.x", cells: { a: "1", b: null }, differs: true, deviating: ["a"] }),
    row("user:alice", { area: "accounts", kind: "user", name: "alice", cells: { a: "enabled", b: null }, differs: true, deviating: ["a", "b"] }),
  ];
  const label = (r: FleetRow) => r.name ?? r.key;
  const all = new Set(["a", "b"]);
  it("keeps the order of the areas", () => {
    expect(sortRows([rows[3], rows[2], rows[0], rows[1]]).map((r) => r.key)).toEqual(["system.dns", "system.timezone", "tunable:kern.x", "user:alice"]);
  });
  it("shows only rows with a marked cell among the firewalls that are shown", () => {
    expect(visibleRows(rows, { area: "", query: "", onlyDifferences: true, hostIds: all }, label).map((r) => r.key)).toEqual(["system.timezone", "tunable:kern.x", "user:alice"]);
    expect(visibleRows(rows, { area: "", query: "", onlyDifferences: true, hostIds: new Set(["a"]) }, label).map((r) => r.key)).toEqual(["tunable:kern.x", "user:alice"]);
    expect(differsAmong(row("h", { compare: false, differs: true, deviating: ["a"] }), all)).toBe(false);
  });
  it("filters by area and by what is typed, ignoring case", () => {
    expect(visibleRows(rows, { area: "tunables", query: "", onlyDifferences: false, hostIds: all }, label).map((r) => r.key)).toEqual(["tunable:kern.x"]);
    expect(visibleRows(rows, { area: "", query: " ALI", onlyDifferences: false, hostIds: all }, label).map((r) => r.key)).toEqual(["user:alice"]);
  });
});

describe("the age of a backup", () => {
  it("is stale after two days", () => {
    const at = "2026-12-17T10:00:00+00:00";
    expect(isStale(at, Date.parse("2026-12-19T09:00:00+00:00"))).toBe(false);
    expect(isStale(at, Date.parse("2026-12-19T11:00:00+00:00"))).toBe(true);
    expect(isStale(null, Date.now())).toBe(false);
  });
});
