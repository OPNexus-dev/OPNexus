import { describe, expect, it } from "vitest";
import { probeWarnings } from "@/components/guarded-change/common";
import type { GuardedChangeProbe } from "@/lib/api";

const p = (x: Partial<GuardedChangeProbe>) => ({ id: "tcp-18081", kind: "tcp", dst: "198.18.110.61", port: 18081, expect: "answered", ...x }) as GuardedChangeProbe;

describe("profile editor warnings", () => {
  it("one single probe that expects an answer is the only positive control", () => {
    expect(probeWarnings([p({}), p({ id: "b", expect: "drop" })])).toEqual([{ key: "probeWarnOnlyControl", probe: "tcp-18081" }]);
  });
  it("two answered probes: no warning", () => {
    expect(probeWarnings([p({}), p({ id: "c", port: 18082 })])).toEqual([]);
  });
  it("the default port 443 on an answered tcp probe is pointed out; a blocking probe on 443 is not", () => {
    expect(probeWarnings([p({ id: "tcp-443", port: 443 }), p({ id: "x", port: 18082 })])).toEqual([{ key: "probeWarnPort443", probe: "tcp-443" }]);
    expect(probeWarnings([p({}), p({}), p({ id: "d", port: 443, expect: "drop" })])).toEqual([]);
  });
});
