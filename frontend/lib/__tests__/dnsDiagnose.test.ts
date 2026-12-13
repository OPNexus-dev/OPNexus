import { describe, expect, it } from "vitest";
import {
  DnsForward, DnsResolveRow, answerData, answerSignature, answersDiffer, forwardTestBlock, hasActiveBlocklist, isTestableForward, ratioPercent,
} from "@/lib/dns";

const row = (host: string, lines: Record<string, string[]>, over: Partial<DnsResolveRow> = {}): DnsResolveRow => ({
  host_id: host, host_name: host, ok: true, error: null,
  records: Object.fromEntries(Object.entries(lines).map(([type, answers]) => [type, { answers, query_time: "5 msec", server: "192.0.2.1" }])), ...over,
});
const fwd = (over: Partial<DnsForward> = {}): DnsForward => ({
  uuid: "f", kind: "forward", enabled: true, domain: "", server: "192.0.2.53", port: 53, verify: "", forward_tcp_upstream: false, forward_first: false, description: "", ...over,
});

describe("answerData", () => {
  it("cuts a record line down to its data", () => {
    expect(answerData("host-a.example.test.\t300\tIN\tA\t192.0.2.10")).toBe("192.0.2.10");
    expect(answerData("host-a.example.test. 120 IN MX 10 mail.example.test.")).toBe("10 mail.example.test.");
  });
  it("keeps a line of another shape whole", () => {
    expect(answerData("  192.0.2.10 ")).toBe("192.0.2.10");
    expect(answerData("a b c")).toBe("a b c");
  });
});

describe("answersDiffer", () => {
  it("does not see a different TTL or name spelling as a difference", () => {
    const a = row("a", { A: ["host-a.example.test.\t300\tIN\tA\t192.0.2.10"] });
    const b = row("b", { A: ["HOST-A.example.test.\t17\tIN\tA\t192.0.2.10"] });
    expect(answerSignature(a)).toBe(answerSignature(b));
    expect(answersDiffer([a, b])).toBe(false);
  });
  it("sees a different address, a missing record and a missing type", () => {
    const a = row("a", { A: ["x. 1 IN A 192.0.2.10"] });
    expect(answersDiffer([a, row("b", { A: ["x. 1 IN A 192.0.2.11"] })])).toBe(true);
    expect(answersDiffer([a, row("b", {})])).toBe(true);
    expect(answersDiffer([a, row("b", { A: ["x. 1 IN A 192.0.2.10"], AAAA: ["x. 1 IN AAAA 2001:db8::1"] })])).toBe(true);
  });
  it("ignores firewalls that did not answer and the order of the answers", () => {
    const a = row("a", { A: ["x. 1 IN A 192.0.2.10", "x. 1 IN A 192.0.2.11"] });
    const b = row("b", { A: ["x. 1 IN A 192.0.2.11", "x. 1 IN A 192.0.2.10"] });
    const down = row("c", {}, { ok: false, error: "unreachable" });
    expect(answersDiffer([a, b, down])).toBe(false);
    expect(answersDiffer([a])).toBe(false);
    expect(answersDiffer([])).toBe(false);
  });
});

describe("forwards that can be tested", () => {
  it("accepts an enabled plain forward on port 53 or without a port", () => {
    expect(isTestableForward(fwd())).toBe(true);
    expect(isTestableForward(fwd({ port: null }))).toBe(true);
    expect(forwardTestBlock(fwd())).toBeNull();
  });
  it("names why a DNS over TLS entry, another port and a switched-off forward cannot", () => {
    expect(forwardTestBlock(fwd({ kind: "dot", port: 853 }))).toBe("dot");
    expect(forwardTestBlock(fwd({ port: 53053 }))).toBe("port");
    expect(forwardTestBlock(fwd({ enabled: false }))).toBe("disabled");
    for (const f of [fwd({ kind: "dot" }), fwd({ port: 5353 }), fwd({ enabled: false })]) expect(isTestableForward(f)).toBe(false);
  });
});

describe("small helpers", () => {
  it("needs an enabled blocklist policy for the blocklist test", () => {
    const b = (enabled: boolean) => ({ uuid: "b", enabled, description: "", types: [], custom_lists: 0, allowlist_count: 0, blocklist_count: 0, wildcard_count: 0, source_nets: [] });
    expect(hasActiveBlocklist(null)).toBe(false);
    expect(hasActiveBlocklist({ blocklists: [] })).toBe(false);
    expect(hasActiveBlocklist({ blocklists: [b(false)] })).toBe(false);
    expect(hasActiveBlocklist({ blocklists: [b(false), b(true)] })).toBe(true);
  });
  it("shows the hit ratio as a percentage with one decimal", () => {
    expect(ratioPercent(0.8881)).toBe(88.8);
    expect(ratioPercent(1)).toBe(100);
    expect(ratioPercent(0)).toBe(0);
    expect(ratioPercent(null)).toBeNull();
  });
});
