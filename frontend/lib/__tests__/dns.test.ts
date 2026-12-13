import { describe, expect, it } from "vitest";
import {
  DnsFleetCounts, DnsOverride, DnsRecordRow, HostDns, ageParts, ageSeconds, aliasNames, aliasesByOverride, countSummary, filterRecords, fqdn,
  isThrottledAnswer, isUnavailable, matchesHostRow, matchesOverride, neverRead, readErrorKey, sectionCounts, throttleRemaining,
} from "@/lib/dns";

const override = (over: Partial<DnsOverride> = {}): DnsOverride => ({
  uuid: "o1", enabled: true, hostname: "host-a", domain: "example.test", rr: "A", server: "192.0.2.10", mx: "", mxprio: null, ttl: null,
  txtdata: "", addptr: false, description: "web", aliases: [], ...over,
});
const dns = (over: Partial<HostDns> = {}): HostDns => ({
  host_id: "h1", host_name: "fw", fetched_at: "2026-12-09T10:00:00Z", source: "settings", overrides: [], forwards: [], acls: [], blocklists: [],
  settings: null, dnsmasq: null, unavailable: [], error: null, ...over,
});

describe("fqdn", () => {
  it("joins host and domain in lower case and leaves out an empty half", () => {
    expect(fqdn("Host-A", "Example.Test")).toBe("host-a.example.test");
    expect(fqdn("host-a", "")).toBe("host-a");
    expect(fqdn("", "example.test")).toBe("example.test");
    expect(fqdn("", "")).toBe("");
  });
});

describe("alias names", () => {
  const withAliases = override({ aliases: [
    { uuid: "a1", enabled: true, hostname: "www", domain: "example.test", description: "" },
    { uuid: "a2", enabled: true, hostname: "intranet", domain: "", description: "" },
    { uuid: "a3", enabled: true, hostname: "", domain: "", description: "" },
  ] });
  it("takes the domain of the override when the alias has none and drops empty ones", () => {
    expect(aliasNames(withAliases)).toEqual(["www.example.test", "intranet.example.test"]);
  });
  it("maps only overrides that have aliases", () => {
    const map = aliasesByOverride([withAliases, override({ uuid: "o2" })]);
    expect([...map.keys()]).toEqual(["o1"]);
  });
});

describe("matchesOverride / filterRecords", () => {
  const rows: DnsRecordRow[] = [
    { host_id: "h1", host_name: "fw-a", override: override({ aliases: [{ uuid: "a1", enabled: true, hostname: "www", domain: "example.test", description: "" }] }) },
    { host_id: "h2", host_name: "fw-b", override: override({ uuid: "o2", hostname: "mail", server: "198.51.100.7", description: "smtp relay", rr: "TXT", txtdata: "v=spf1 -all" }) },
  ];
  it("matches name, alias, address, description and text, case blind", () => {
    expect(matchesOverride(rows[0].override, "HOST-A")).toBe(true);
    expect(matchesOverride(rows[0].override, "www.example")).toBe(true);
    expect(matchesOverride(rows[0].override, "192.0.2")).toBe(true);
    expect(matchesOverride(rows[1].override, "SMTP")).toBe(true);
    expect(matchesOverride(rows[1].override, "spf1")).toBe(true);
    expect(matchesOverride(rows[1].override, "nothing")).toBe(false);
  });
  it("an empty or blank query keeps every row", () => {
    expect(filterRecords(rows, "")).toHaveLength(2);
    expect(filterRecords(rows, "   ")).toHaveLength(2);
  });
  it("filters to the rows that match", () => {
    expect(filterRecords(rows, "mail").map((r) => r.host_name)).toEqual(["fw-b"]);
  });
});

describe("countSummary", () => {
  it("lists only counts above zero in a fixed order", () => {
    const counts: DnsFleetCounts = { overrides: 7, aliases: 0, forwards: 2, dot: 1, acls: 6, blocklists: 0 };
    expect(countSummary(counts)).toEqual([
      { key: "overrides", count: 7 }, { key: "forwards", count: 2 }, { key: "dot", count: 1 }, { key: "acls", count: 6 },
    ]);
    expect(countSummary({ overrides: 0, aliases: 0, forwards: 0, dot: 0, acls: 0, blocklists: 0 })).toEqual([]);
  });
});

describe("age", () => {
  const now = Date.parse("2026-12-09T10:10:00Z");
  it("counts whole seconds and never goes negative", () => {
    expect(ageSeconds("2026-12-09T10:00:00Z", now)).toBe(600);
    expect(ageSeconds("2026-12-09T10:20:00Z", now)).toBe(0);
    expect(ageSeconds(null, now)).toBeNull();
    expect(ageSeconds("not a date", now)).toBeNull();
  });
  it("picks the unit", () => {
    expect(ageParts(3)).toEqual({ unit: "justNow", n: 0 });
    expect(ageParts(45)).toEqual({ unit: "seconds", n: 45 });
    expect(ageParts(600)).toEqual({ unit: "minutes", n: 10 });
    expect(ageParts(7300)).toEqual({ unit: "hours", n: 2 });
    expect(ageParts(200000)).toEqual({ unit: "days", n: 2 });
  });
});

describe("throttle", () => {
  const now = Date.parse("2026-12-09T10:00:20Z");
  it("counts the 60 seconds from the last reading", () => {
    expect(throttleRemaining("2026-12-09T10:00:00Z", now)).toBe(40);
    expect(throttleRemaining("2026-12-09T09:00:00Z", now)).toBe(0);
    expect(throttleRemaining(null, now)).toBe(0);
  });
  it("recognises the stored copy: same time of reading and same error", () => {
    const before = dns();
    expect(isThrottledAnswer(before, dns())).toBe(true);
    expect(isThrottledAnswer(before, dns({ fetched_at: "2026-12-09T10:05:00Z" }))).toBe(false);
    expect(isThrottledAnswer(before, dns({ error: "unreachable" }))).toBe(false);
    expect(isThrottledAnswer(null, dns())).toBe(false);
  });
});

describe("sections", () => {
  it("knows what the firewall did not deliver", () => {
    expect(isUnavailable(dns({ unavailable: ["acls", "settings"] }), "acls")).toBe(true);
    expect(isUnavailable(dns({ unavailable: ["acls"] }), "blocklists")).toBe(false);
  });
  it("counts forwards and DNS over TLS apart", () => {
    const base = { enabled: true, domain: "", server: "192.0.2.53", port: null, verify: "", forward_tcp_upstream: false, forward_first: false, description: "" };
    const counts = sectionCounts(dns({ forwards: [{ uuid: "f1", kind: "forward", ...base }, { uuid: "f2", kind: "dot", ...base }, { uuid: "f3", kind: "dot", ...base }] }), 4);
    expect(counts).toEqual({ entries: 4, forwards: 1, dot: 2, acls: 0, blocklists: 0 });
  });
  it("a firewall that was never read has no data", () => {
    expect(neverRead(dns({ fetched_at: null }))).toBe(true);
    expect(neverRead(dns())).toBe(false);
  });
  it("reduces read errors to the four the server knows", () => {
    expect(readErrorKey(null)).toBeNull();
    expect(readErrorKey("forbidden")).toBe("forbidden");
    expect(readErrorKey("invalid_answer")).toBe("invalid_answer");
    expect(readErrorKey("too_large")).toBe("too_large");
    expect(readErrorKey("timeout")).toBe("unreachable");
  });
});

describe("matchesHostRow (filter of the entries list)", () => {
  const row = { hostname: "host-a", domain: "example.test", server: "192.0.2.10", description: "Web Server" };
  it("matches the full name, the address, the description and an alias name, case blind", () => {
    expect(matchesHostRow(row, [], "host-a.example.test")).toBe(true);
    expect(matchesHostRow(row, [], "  HOST-A ")).toBe(true);
    expect(matchesHostRow(row, [], "192.0.2.1")).toBe(true);
    expect(matchesHostRow(row, [], "web server")).toBe(true);
    expect(matchesHostRow(row, ["www.example.test"], "www.example.test")).toBe(true);
  });
  it("does not match what is not there, and an empty filter matches everything", () => {
    expect(matchesHostRow(row, ["www.example.test"], "host-b")).toBe(false);
    expect(matchesHostRow(row, [], "www.example.test")).toBe(false);
    expect(matchesHostRow(row, [], "")).toBe(true);
    expect(matchesHostRow(row, [], "   ")).toBe(true);
    expect(matchesHostRow({ ...row, hostname: "", description: "" }, [], "example.test")).toBe(true);
  });
});
