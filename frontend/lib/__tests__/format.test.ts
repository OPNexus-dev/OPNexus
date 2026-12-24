import { describe, expect, it } from "vitest";
import { shortenMiddle } from "@/lib/format";

describe("shortenMiddle", () => {
  it("leaves short values alone", () => {
    expect(shortenMiddle("10.0.0.1")).toBe("10.0.0.1");
    expect(shortenMiddle("a".repeat(22))).toBe("a".repeat(22));
  });

  it("keeps the start and the end of a long value and never exceeds the limit", () => {
    const v = "fe80::1234:56ff:fe78:9abc:def0";
    const out = shortenMiddle(v, 22);
    expect(out.length).toBeLessThanOrEqual(22);
    expect(out.startsWith("fe80::1234")).toBe(true);
    expect(out.endsWith("9abc:def0")).toBe(true);
    expect(out).toContain("…");
  });

  it("keeps two addresses that differ only at the end distinguishable", () => {
    const a = shortenMiddle("fe80::1234:56ff:fe78:9abc:0001", 22);
    const b = shortenMiddle("fe80::1234:56ff:fe78:9abc:0002", 22);
    expect(a).not.toBe(b);
  });
});
