import { describe, expect, it } from "vitest";
import { autoProbeId } from "@/components/guarded-change/common";
import type { GuardedChangeProbe } from "@/lib/api";

const p = (x: Partial<GuardedChangeProbe>) => ({ id: "", kind: "tcp", dst: "198.18.110.61", expect: "answered", ...x }) as GuardedChangeProbe;

describe("probe names from what the probe checks", () => {
  it("kind and port, ping by the last part of the address, dns by the name", () => {
    expect(autoProbeId(p({ port: 18081 }))).toBe("tcp-18081");
    expect(autoProbeId(p({ kind: "udp", port: 53 }))).toBe("udp-53");
    expect(autoProbeId(p({ kind: "icmp" }))).toBe("ping-61");
    expect(autoProbeId(p({ kind: "icmp", dst: "2001:db8:5c:10::61" }))).toBe("ping-61");
    expect(autoProbeId(p({ kind: "dns", name: "erp.example.com" }))).toBe("dns-erp-example-com");
  });
  it("always a valid name (letters, digits, - and _, at most 40)", () => {
    expect(autoProbeId(p({ kind: "dns", name: "x".repeat(80) }))).toMatch(/^[A-Za-z0-9_-]{1,40}$/);
  });
});
