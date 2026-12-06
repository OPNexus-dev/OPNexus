import { describe, expect, it } from "vitest";
import { awaitingConfirmation, cannotDecideKey, changeSections, clock, deploymentsOf, isOwnRequest, objectPage, secondsUntil, showValue, summaryKey } from "@/lib/approvalView";

describe("changeSections: one picture for every kind of request", () => {
  it("a policy plan: the firewalls with field / before / after", () => {
    const [s] = changeSections({ hosts: [{ host_id: "h1", host_name: "fw-a", action: "update", message: null, changes: [{ field: "descr", before: "a", after: "b" }] }], warnings: ["careful"] });
    expect(s.hosts).toHaveLength(1);
    expect(s.hosts[0]).toMatchObject({ name: "fw-a", hostId: "h1", action: "update", changes: [{ field: "descr", before: "a", after: "b" }] });
    expect(s.warnings).toEqual([{ text: "careful", code: null, params: {} }]);
    expect(s.network).toBe(false);
  });

  it("a bulk request: one section per object, titled with the object", () => {
    const sections = changeSections({ items: [{ object: "A", preview: { hosts: [] } }, { object: "B", preview: { hosts: [{ host_name: "fw-b", changes: [] }] } }] });
    expect(sections.map((s) => s.title)).toEqual(["A", "B"]);
    expect(sections[1].hosts[0].name).toBe("fw-b");
  });

  it("a network change: the changes at the top, findings as codes, the acknowledgement flag", () => {
    const [s] = changeSections({ can_execute: true, requires_acknowledgement: true, blocks: [{ code: "b1", params: { n: 1 } }], risks: [{ code: "r1" }], warnings: [], changes: [{ field: "ipaddr", before: null, after: "10.0.0.2" }] });
    expect(s.network).toBe(true);
    expect(s.requiresAcknowledgement).toBe(true);
    expect(s.changes).toEqual([{ field: "ipaddr", before: null, after: "10.0.0.2" }]);
    expect(s.blocks).toEqual([{ text: null, code: "b1", params: { n: "1" } }]);
    expect(s.risks[0].code).toBe("r1");
  });

  it("the kinds that only name their firewalls, and anything unexpected, do not break it", () => {
    expect(changeSections({ object: "cert", hosts: ["fw-a", "fw-b"] })[0].hosts.map((h) => h.name)).toEqual(["fw-a", "fw-b"]);
    for (const odd of [null, undefined, "x", 3, [], { hosts: "no", changes: 5 }]) {
      const [s] = changeSections(odd);
      expect(s.hosts).toEqual([]);
      expect(s.changes).toEqual([]);
    }
  });

  it("showValue: empty as a dash, objects as plain JSON", () => {
    expect(showValue(null)).toBe("—");
    expect(showValue("")).toBe("—");
    expect(showValue(0)).toBe("0");
    expect(showValue(false)).toBe("false");
    expect(showValue({ a: 1 })).toBe('{"a":1}');
  });
});

describe("the small helpers", () => {
  it("summaryKey keeps the server's code and falls back to the route key", () => {
    expect(summaryKey({ route_key: "rules.deploy", summary: { code: "approvals.summary.rules.deploy", params: { name: "x" } } })).toEqual({ key: "approvals.summary.rules.deploy", params: { name: "x" } });
    expect(summaryKey({ route_key: "rules.delete", summary: null }).key).toBe("approvals.summary.rules.delete");
    expect(summaryKey({ route_key: "rules.delete", summary: { code: "something.else" } }).key).toBe("approvals.summary.rules.delete");
  });

  it("isOwnRequest: by name, also for a request filed with a token, never for a prefix", () => {
    expect(isOwnRequest({ requested_by_name: "admin" }, "admin")).toBe(true);
    expect(isOwnRequest({ requested_by_name: "admin (API: ci)" }, "admin")).toBe(true);
    expect(isOwnRequest({ requested_by_name: "administrator" }, "admin")).toBe(false);
    expect(isOwnRequest({ requested_by_name: "admin" }, undefined)).toBe(false);
  });

  it("cannotDecideKey maps every reason of the server", () => {
    for (const r of ["own_request", "permission", "not_open", "expired", "stale", "requester_invalid"] as const) expect(cannotDecideKey(r)).toBe(`approvals.decide.cannot.${r}`);
    expect(cannotDecideKey(null)).toBe("approvals.decide.cannot.unknown");
  });

  it("deploymentsOf reads what the server kept; only 'pending' waits for a confirmation", () => {
    const d = deploymentsOf({ summary: { deployments: [{ host_id: "h1", host_name: "fw-a", status: "pending", revert_deadline: "2026-12-05T10:00:00Z" }, { host_id: "h2", status: "success" }] } });
    expect(d.map((x) => [x.hostName, x.status, awaitingConfirmation(x)])).toEqual([["fw-a", "pending", true], ["h2", "success", false]]);
    expect(deploymentsOf(undefined)).toEqual([]);
    expect(deploymentsOf({ summary: { deployments: "x" as never } })).toEqual([]);
  });

  it("secondsUntil and clock", () => {
    const now = Date.parse("2026-12-05T10:00:00Z");
    expect(secondsUntil("2026-12-05T10:01:15Z", now)).toBe(75);
    expect(secondsUntil("2026-12-05T09:00:00Z", now)).toBe(0);
    expect(secondsUntil(null, now)).toBeNull();
    expect(secondsUntil("nonsense", now)).toBeNull();
    expect(clock(75)).toBe("1:15");
    expect(clock(5)).toBe("0:05");
  });

  it("objectPage knows the pages of the kinds", () => {
    expect(objectPage("rule")).toBe("/rules");
    expect(objectPage("port_forward")).toBe("/nat");
    expect(objectPage("wireguard")).toBe("/wireguard");
    expect(objectPage("nothing")).toBeNull();
  });
});
