// Types and small helpers of the name and address sampler (1.44 Phase 2, P2-08). Mirrors backend/app/schemas/naming.py. Numbers only: the sampler stores
// no lease, no MAC address and no name of a device.
import type { SparklinePoint } from "@/components/ui/Sparkline";

export interface PoolUsagePoint { at: string; used: number | null; size: number | null }

export interface PoolUsage {
  service: "kea" | "dnsmasq" | "isc";
  /** "kea:198.51.100.0/24", "dnsmasq:lan:198.51.100.41-198.51.100.245", "isc:lan:192.0.2.100-192.0.2.199" */
  key: string;
  /** Addresses in the pool; null = not measurable (an IPv6 or constructor range of dnsmasq). */
  size: number | null;
  /** Active leases inside the pool; null = not counted this round. */
  used: number | null;
  percent: number | null;
  sampled_at: string;
  over_threshold: boolean;
  history: PoolUsagePoint[];
}

export interface DhcpUsage {
  host_id: string;
  sampler_enabled: boolean;
  threshold_percent: number;
  sampled_at: string | null;
  /** The newest sample is not older than 15 minutes. */
  fresh: boolean;
  pools: PoolUsage[];
  leases_active: Record<string, number>;
}

export interface DnsUsagePoint { at: string; queries: number | null; hit_ratio: number | null }

export interface DnsUsage {
  host_id: string;
  sampler_enabled: boolean;
  sampled_at: string | null;
  fresh: boolean;
  queries_total: number | null;
  cache_hits_total: number | null;
  hit_ratio: number | null;
  points: DnsUsagePoint[];
}

/** The part of a pool key that names the pool without the service ("lan:198.51.100.41-198.51.100.245", "198.51.100.0/24"). */
export function poolLabel(key: string): string {
  const at = key.indexOf(":");
  return at < 0 ? key : key.slice(at + 1);
}

/** Percent of a pool for a bar: 0 to 100, null when there is nothing to show. */
export function barPercent(pool: Pick<PoolUsage, "size" | "used">): number | null {
  if (!pool.size || pool.used === null) return null;
  return Math.max(0, Math.min(100, (pool.used * 100) / pool.size));
}

/** The 24-hour line of a pool in percent; buckets that were not counted are left out. */
export function poolSeries(pool: PoolUsage): SparklinePoint[] {
  return pool.history.filter((p) => p.size && p.used !== null).map((p) => ({ t: p.at, v: Math.round(((p.used as number) * 1000) / (p.size as number)) / 10 }));
}

/** The 24-hour line of the Unbound queries per 15 minutes; buckets without a number (the first one, after a restart) are left out. */
export function querySeries(points: DnsUsagePoint[]): SparklinePoint[] {
  return points.filter((p) => p.queries !== null).map((p) => ({ t: p.at, v: p.queries as number }));
}
