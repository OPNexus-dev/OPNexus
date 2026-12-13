import { render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DhcpPoolUsage } from "@/components/network/DhcpPoolUsage";
import type { HostNetwork } from "@/lib/api";
import type { DhcpServices, DhcpServiceState } from "@/lib/dhcp";
import type { DhcpUsage, PoolUsage } from "@/lib/naming";

// P2-08 (1.44 Phase 2): the card "Pool usage" on Netzwerk > DHCP. Numbers only; a firewall is never asked from here (the server reads its own samples).
const getDhcpUsage = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({ ...(await importOriginal<typeof import("@/lib/api")>()), api: { getDhcpUsage: (...a: unknown[]) => getDhcpUsage(...a) } }));

const network = { host_id: "h1", host_name: "fw" } as unknown as HostNetwork;
const state = (installed: boolean | null): DhcpServiceState => ({ installed, enabled: installed, running: installed, interfaces: [] });
const services = (over: Partial<DhcpServices> = {}): DhcpServices => ({ backend: "kea", dnsmasq: state(false), kea: state(true), isc: state(false), unavailable: [], ...over });
const props = (s: DhcpServices | null) => ({ network, onChange: vi.fn(), readOnly: false, services: s });

const pool = (over: Partial<PoolUsage> = {}): PoolUsage => ({
  service: "kea", key: "kea:198.51.100.0/24", size: 100, used: 40, percent: 40, sampled_at: "2026-12-10T10:00:00Z", over_threshold: false, history: [], ...over,
});
const usage = (over: Partial<DhcpUsage> = {}): DhcpUsage => ({
  host_id: "h1", sampler_enabled: true, threshold_percent: 90, sampled_at: "2026-12-10T10:00:00Z", fresh: true, pools: [pool()], leases_active: { kea: 41 }, ...over,
});

beforeEach(() => {
  getDhcpUsage.mockReset();
});

describe("DhcpPoolUsage", () => {
  it("shows nothing and asks nothing while the services are unknown or none is installed", () => {
    const first = render(<DhcpPoolUsage {...props(null)} />);
    expect(first.container).toBeEmptyDOMElement();
    first.unmount();
    const second = render(<DhcpPoolUsage {...props(services({ kea: state(false) }))} />);
    expect(second.container).toBeEmptyDOMElement();
    expect(getDhcpUsage).not.toHaveBeenCalled();
  });

  it("shows a pool as a bar with its numbers and the leases of the service", async () => {
    getDhcpUsage.mockResolvedValue(usage());
    render(<DhcpPoolUsage {...props(services())} />);
    const row = await screen.findByTestId("dhcp-pool-kea:198.51.100.0/24");
    expect(within(row).getByText("198.51.100.0/24")).toBeInTheDocument();
    expect(within(row).getByRole("progressbar")).toHaveAttribute("aria-valuenow", "40");
    expect(within(row).getByTestId("dhcp-pool-numbers")).toHaveTextContent("network.dhcp.usage.numbers");
    expect(within(row).queryByText("network.dhcp.usage.full")).toBeNull();
    expect(screen.getByTestId("dhcp-pool-leases")).toHaveTextContent("network.dhcp.usage.leases");
    expect(getDhcpUsage).toHaveBeenCalledTimes(1);
    expect(getDhcpUsage).toHaveBeenCalledWith("h1");
  });

  it("marks a pool at or above the threshold", async () => {
    getDhcpUsage.mockResolvedValue(usage({ pools: [pool({ used: 95, percent: 95, over_threshold: true })] }));
    render(<DhcpPoolUsage {...props(services())} />);
    const row = await screen.findByTestId("dhcp-pool-kea:198.51.100.0/24");
    expect(within(row).getByText("network.dhcp.usage.full")).toBeInTheDocument();
    expect(within(row).getByRole("progressbar")).toHaveAttribute("aria-valuenow", "95");
  });

  it("says why a pool has no bar: not measurable, or not counted this round", async () => {
    getDhcpUsage.mockResolvedValue(usage({ pools: [
      pool({ service: "dnsmasq", key: "dnsmasq:lan:::1000-::2000", size: null, used: null, percent: null }),
      pool({ key: "kea:192.0.2.0/24", size: 50, used: null, percent: null }),
    ] }));
    render(<DhcpPoolUsage {...props(services({ dnsmasq: state(true) }))} />);
    const [a, b] = await screen.findAllByTestId("dhcp-pool-unknown");
    expect(a).toHaveTextContent("network.dhcp.usage.notMeasurable");
    expect(b).toHaveTextContent("network.dhcp.usage.notCounted");
    expect(screen.queryByRole("progressbar")).toBeNull();
  });

  it("explains an off sampler and an empty list, and marks old numbers", async () => {
    getDhcpUsage.mockResolvedValue(usage({ sampler_enabled: false, pools: [], leases_active: {} }));
    const off = render(<DhcpPoolUsage {...props(services())} />);
    expect(await screen.findByTestId("dhcp-pool-usage-off")).toBeInTheDocument();
    off.unmount();
    getDhcpUsage.mockResolvedValue(usage({ pools: [], leases_active: {} }));
    const none = render(<DhcpPoolUsage {...props(services())} />);
    expect(await screen.findByTestId("dhcp-pool-usage-none")).toBeInTheDocument();
    none.unmount();
    getDhcpUsage.mockResolvedValue(usage({ fresh: false }));
    render(<DhcpPoolUsage {...props(services())} />);
    expect(await screen.findByText("network.dhcp.usage.stale")).toBeInTheDocument();
  });

  it("shows a failed load as a line and keeps the rest of the page", async () => {
    getDhcpUsage.mockRejectedValue(new Error("x"));
    render(<DhcpPoolUsage {...props(services())} />);
    await waitFor(() => expect(screen.getByTestId("dhcp-pool-usage-error")).toBeInTheDocument());
  });
});
