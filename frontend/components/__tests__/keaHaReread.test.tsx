import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DhcpKeaHa } from "@/components/network/DhcpKeaHa";
import { DhcpFrame } from "@/components/network/DhcpFrame";
import { KeaHaClusterRow } from "@/components/network/KeaHaClusterRow";
import type { HostNetwork } from "@/lib/api";
import type { DhcpServices, KeaHaCluster, KeaHaNode } from "@/lib/dhcp";

// RV15b M3: after a sync or an apply the Kea HA cards read the firewall again: the state card, the cluster row and the service bar of the DHCP page.
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn(), replace: vi.fn() }) }));
const getKeaHa = vi.fn();
const getKeaHaCluster = vi.fn();
const getKeaHaState = vi.fn();
const getDhcpOverview = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: {
    getKeaHa: (...a: unknown[]) => getKeaHa(...a),
    getKeaHaCluster: (...a: unknown[]) => getKeaHaCluster(...a),
    getKeaHaState: (...a: unknown[]) => getKeaHaState(...a),
    getDhcpOverview: (...a: unknown[]) => getDhcpOverview(...a),
    me: () => Promise.resolve({ authenticated: true, permissions: [] }),
  },
}));

const state = (installed: boolean | null) => ({ installed, enabled: installed, running: installed, interfaces: [] });
const services = (kea: boolean | null): DhcpServices => ({ backend: "kea", dnsmasq: state(false), kea: state(kea), isc: state(false), unavailable: [] });
const network = { host_id: "h1", host_name: "fw" } as unknown as HostNetwork;
const ha = { enabled: true, this_server_name_effective: "host-a", explicit_name: true, peers: [] };
const node = (over: Partial<KeaHaNode> = {}): KeaHaNode => ({ host_id: "h1", status: "ok", findings: [], kea_ha: ha, ...over });
const st = { host_id: "h1", status: "ok", ha_enabled: true, state: "hot-standby", partner_state: "ready", changed_at: null, local_dhcp: "on", partner_interrupted: false, interrupted_since: null, interrupted_seconds: null, service: "running", recent: [], config_failed: false, truncated: false, findings: [] };

beforeEach(() => {
  [getKeaHa, getKeaHaCluster, getKeaHaState, getDhcpOverview].forEach((m) => m.mockReset());
  getKeaHaState.mockResolvedValue(st);
});

describe("Kea HA cards read again (RV15b M3)", () => {
  it("the state card reads the log again when the card above has read the firewall again (saved setup applied)", async () => {
    getKeaHa.mockResolvedValueOnce(node({ saved_batch: { batch_id: "b-1" } as never })).mockResolvedValue(node());
    const props = { onChange: vi.fn(), readOnly: false, services: services(true) };
    const { rerender } = render(<DhcpKeaHa network={network} {...props} />);
    await screen.findByTestId("kea-ha-state-stale");
    expect(getKeaHaState).toHaveBeenCalledTimes(1);
    rerender(<DhcpKeaHa network={{ ...network }} {...props} />);       // the page read the inventory again after the apply
    await waitFor(() => expect(getKeaHaState).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.queryByTestId("kea-ha-state-stale")).toBeNull());
  });

  it("the cluster row reads the comparison and the state of each node again when the page asks for it", async () => {
    const cluster: KeaHaCluster = { cluster_name: "c", compared: ["a", "b"], unreachable: [], findings: [], nodes: [
      { host_id: "h1", host_name: "a", status: "ok", kea_ha: ha }, { host_id: "h2", host_name: "b", status: "ok", kea_ha: ha },
    ] };
    getKeaHaCluster.mockImplementation(() => Promise.resolve({ ...cluster }));      // every read is a new object, like a real answer
    const { rerender } = render(<KeaHaClusterRow cluster="c" reloadKey={0} />);
    await waitFor(() => expect(getKeaHaState).toHaveBeenCalledTimes(2));
    rerender(<KeaHaClusterRow cluster="c" reloadKey={1} />);
    await waitFor(() => expect(getKeaHaCluster).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(getKeaHaState).toHaveBeenCalledTimes(4));
  });

  it("the DHCP page bar reads the overview again on a reload key and keeps the page mounted (no skeleton)", async () => {
    const overview = (kea: boolean) => ({ host_id: "h1", services: { backend: "kea", dnsmasq: state(false), kea: state(kea), isc: state(false), unavailable: [] }, kea_ha: null });
    getDhcpOverview.mockResolvedValueOnce(overview(false)).mockResolvedValue(overview(true));
    const frame = (key: number) => <DhcpFrame network={network} onChange={vi.fn() as never} readOnly reloadKey={key} sub="x"><div data-testid="child">child</div></DhcpFrame>;
    const { rerender } = render(frame(0));
    await waitFor(() => expect(getDhcpOverview).toHaveBeenCalledTimes(1));
    await screen.findByText("network.dhcp.backendNone");
    rerender(frame(1));
    expect(screen.queryByText("common.loading")).toBeNull();           // the old bar stays until the new answer is there
    await waitFor(() => expect(getDhcpOverview).toHaveBeenCalledTimes(2));
    await screen.findByText("network.dhcp.service.kea");
    expect(screen.getByTestId("child")).toBeInTheDocument();
  });
});
