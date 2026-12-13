import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DnsUsageHistory } from "@/components/network/DnsUsageHistory";
import type { DnsUsage } from "@/lib/naming";

// P2-08 (1.44 Phase 2): the course of the Unbound sums under the statistics of Netzwerk > DNS. Numbers only, from the sampler.
const getDnsUsage = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({ ...(await importOriginal<typeof import("@/lib/api")>()), api: { getDnsUsage: (...a: unknown[]) => getDnsUsage(...a) } }));

const usage = (over: Partial<DnsUsage> = {}): DnsUsage => ({
  host_id: "h1", sampler_enabled: true, sampled_at: "2026-12-10T10:00:00Z", fresh: true, queries_total: 1000, cache_hits_total: 750, hit_ratio: 0.75,
  points: [{ at: "2026-12-10T09:30:00Z", queries: null, hit_ratio: null }, { at: "2026-12-10T09:45:00Z", queries: 120, hit_ratio: 0.8 }, { at: "2026-12-10T10:00:00Z", queries: 90, hit_ratio: 0.7 }],
  ...over,
});

beforeEach(() => {
  getDnsUsage.mockReset();
});

describe("DnsUsageHistory", () => {
  it("shows nothing until there is a sample", async () => {
    getDnsUsage.mockResolvedValue(usage({ sampled_at: null, points: [] }));
    const { container } = render(<DnsUsageHistory hostId="h1" />);
    await waitFor(() => expect(getDnsUsage).toHaveBeenCalledWith("h1"));
    expect(container).toBeEmptyDOMElement();
  });

  it("draws the queries per 15 minutes and names the cache share", async () => {
    getDnsUsage.mockResolvedValue(usage());
    render(<DnsUsageHistory hostId="h1" />);
    expect(await screen.findByTestId("dns-usage")).toBeInTheDocument();
    expect(screen.getByText("network.dns.usage.queries")).toBeInTheDocument();
    expect(screen.getByTestId("dns-usage-ratio")).toHaveTextContent("network.dns.usage.ratio");
    expect(screen.queryByTestId("dns-usage-few")).toBeNull();
  });

  it("says so when there are too few points, and marks old numbers", async () => {
    getDnsUsage.mockResolvedValue(usage({ fresh: false, points: [{ at: "2026-12-10T10:00:00Z", queries: null, hit_ratio: null }] }));
    render(<DnsUsageHistory hostId="h1" />);
    expect(await screen.findByTestId("dns-usage-few")).toBeInTheDocument();
    expect(screen.getByText("network.dns.usage.stale")).toBeInTheDocument();
  });

  it("shows a failed load as a line", async () => {
    getDnsUsage.mockRejectedValue(new Error("x"));
    render(<DnsUsageHistory hostId="h1" />);
    await waitFor(() => expect(screen.getByTestId("dns-usage-error")).toBeInTheDocument());
  });
});
