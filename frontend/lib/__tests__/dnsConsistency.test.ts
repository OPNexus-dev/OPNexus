import { describe, expect, it } from "vitest";
import { DNS_FINDING_CODES, DnsFinding, findingKey, findingLines } from "@/lib/dns";

const report = {
  checked: [{ host_id: "h2", host_name: "fw-b" }, { host_id: "h1", host_name: "fw-a" }],
  unchecked: [{ host_id: "h3", host_name: "fw-c" }],
};
const finding = (over: Partial<DnsFinding> = {}): DnsFinding => ({ code: "name_different_targets", name: "host-a.example.test", rr: "A", entries: [], ...over });

describe("findingLines", () => {
  it("names the firewalls, sorted by firewall name and then value", () => {
    const lines = findingLines(finding({ entries: [{ host_id: "h2", value: "198.51.100.10" }, { host_id: "h1", value: "192.0.2.11" }, { host_id: "h1", value: "192.0.2.10" }] }), report);
    expect(lines.map((l) => [l.hostName, l.value])).toEqual([["fw-a", "192.0.2.10"], ["fw-a", "192.0.2.11"], ["fw-b", "198.51.100.10"]]);
  });

  it("shows a firewall that is not in the report any more with a null name, last", () => {
    const lines = findingLines(finding({ entries: [{ host_id: "gone", value: "x" }, { host_id: "h1", value: "y" }] }), report);
    expect(lines.map((l) => l.hostName)).toEqual(["fw-a", null]);
  });

  it("drops a repeated firewall and value", () => {
    const entries = [{ host_id: "h1", value: "192.0.2.10" }, { host_id: "h1", value: "192.0.2.10" }];
    expect(findingLines(finding({ entries }), report)).toHaveLength(1);
  });

  it("knows the names of firewalls that were not checked", () => {
    expect(findingLines(finding({ entries: [{ host_id: "h3", value: "x" }] }), report)[0].hostName).toBe("fw-c");
  });
});

describe("findingKey and codes", () => {
  it("tells findings of one rule apart by name and type", () => {
    expect(findingKey(finding())).not.toBe(findingKey(finding({ rr: "AAAA" })));
    expect(findingKey(finding())).not.toBe(findingKey(finding({ name: "host-b.example.test" })));
  });

  it("lists the six rules of the server", () => {
    expect(DNS_FINDING_CODES).toHaveLength(6);
    expect(new Set(DNS_FINDING_CODES).size).toBe(6);
  });
});
