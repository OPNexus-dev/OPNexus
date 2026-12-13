import { describe, expect, it } from "vitest";
import { PoolUsage, barPercent, poolLabel, poolSeries, querySeries } from "@/lib/naming";

const pool = (over: Partial<PoolUsage> = {}): PoolUsage => ({
  service: "kea", key: "kea:198.51.100.0/24", size: 200, used: 50, percent: 25, sampled_at: "2026-12-10T10:00:00Z", over_threshold: false, history: [], ...over,
});

describe("naming helpers (P2-08)", () => {
  it("poolLabel drops the service and keeps the rest, also when the rest has colons", () => {
    expect(poolLabel("kea:198.51.100.0/24")).toBe("198.51.100.0/24");
    expect(poolLabel("isc:lan:192.0.2.100-192.0.2.199")).toBe("lan:192.0.2.100-192.0.2.199");
    expect(poolLabel("plain")).toBe("plain");
  });

  it("barPercent is a share between 0 and 100 or null", () => {
    expect(barPercent(pool())).toBe(25);
    expect(barPercent(pool({ used: 500 }))).toBe(100);
    expect(barPercent(pool({ used: null }))).toBeNull();
    expect(barPercent(pool({ size: null }))).toBeNull();
    expect(barPercent(pool({ size: 0 }))).toBeNull();
  });

  it("poolSeries leaves out buckets that were not counted and rounds to one decimal", () => {
    const series = poolSeries(pool({ history: [
      { at: "a", used: 10, size: 300 }, { at: "b", used: null, size: 300 }, { at: "c", used: 3, size: null }, { at: "d", used: 150, size: 300 },
    ] }));
    expect(series).toEqual([{ t: "a", v: 3.3 }, { t: "d", v: 50 }]);
  });

  it("querySeries leaves out buckets without a number", () => {
    expect(querySeries([{ at: "a", queries: null, hit_ratio: null }, { at: "b", queries: 7, hit_ratio: 0.5 }])).toEqual([{ t: "b", v: 7 }]);
  });
});
