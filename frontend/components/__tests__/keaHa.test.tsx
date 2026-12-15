import { render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DhcpKeaHa } from "@/components/network/DhcpKeaHa";
import { KeaHaClusterRow } from "@/components/network/KeaHaClusterRow";
import type { HostNetwork } from "@/lib/api";
import type { DhcpServices, KeaHaCluster, KeaHaNode } from "@/lib/dhcp";

const getKeaHa = vi.fn();
const getKeaHaCluster = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: { getKeaHa: (...a: unknown[]) => getKeaHa(...a), getKeaHaCluster: (...a: unknown[]) => getKeaHaCluster(...a), me: () => Promise.resolve({ authenticated: true, permissions: [] }) },
}));

const state = (installed: boolean | null) => ({ installed, enabled: installed, running: installed, interfaces: [] });
const services = (kea: boolean | null): DhcpServices => ({ backend: "kea", dnsmasq: state(false), kea: state(kea), isc: state(false), unavailable: [] });
const network = { host_id: "h1", host_name: "fw" } as unknown as HostNetwork;
const props = (kea: boolean | null) => ({ network, onChange: vi.fn(), readOnly: false, services: services(kea) });

const node = (over: Partial<KeaHaNode> = {}): KeaHaNode => ({
  host_id: "h1", status: "ok", findings: [],
  kea_ha: { enabled: true, this_server_name_effective: "host-a", explicit_name: true, peers: [{ name: "host-a", role: "primary", url_host: "192.0.2.2", url_port: 8000 }, { name: "host-b", role: "standby", url_host: "192.0.2.3", url_port: 8000 }] },
  ...over,
});

beforeEach(() => {
  getKeaHa.mockReset();
  getKeaHaCluster.mockReset();
});

describe("DhcpKeaHa", () => {
  it("shows nothing and asks nothing while Kea is missing or unknown", () => {
    for (const kea of [false, null]) {
      const { container, unmount } = render(<DhcpKeaHa {...props(kea)} />);
      expect(container).toBeEmptyDOMElement();
      unmount();
    }
    expect(getKeaHa).not.toHaveBeenCalled();
  });

  it("shows the name, the peers with host and port, and the node checks", async () => {
    getKeaHa.mockResolvedValue(node({ findings: [
      { id: "kea_ha.roles", severity: "error", passed: false, params: { primary: 2, standby: 0, peers: 2 } },
      { id: "kea_ha.enabled_without_kea", severity: "warning", passed: true, params: {} },
      { id: "kea_ha.name_not_in_peers", severity: "error", passed: null, params: { reason: "name_unknown" } },
    ] }));
    render(<DhcpKeaHa {...props(true)} />);
    const settings = await screen.findByTestId("dhcp-kea-ha-settings");
    expect(settings).toHaveTextContent("host-a");
    const peers = screen.getAllByTestId("dhcp-kea-ha-peer");
    expect(peers[0]).toHaveTextContent("host-a (network.dhcp.keaHa.role.primary) 192.0.2.2:8000");
    expect(peers[1]).toHaveTextContent("192.0.2.3:8000");
    expect(getKeaHa).toHaveBeenCalledWith("h1");
    expect(within(screen.getByTestId("kea-ha-roles")).getByText("network.dhcp.keaHa.checks.roles.title")).toBeInTheDocument();
    expect(screen.getByTestId("kea-ha-name_not_in_peers")).toHaveTextContent("network.dhcp.keaHa.reason.name_unknown");
    expect(screen.getByTestId("dhcp-kea-ha-checks-passed")).toHaveTextContent("network.dhcp.keaHa.checks.enabled_without_kea.title");
  });

  it("says HA is off, without checks", async () => {
    getKeaHa.mockResolvedValue(node({ kea_ha: { enabled: false, this_server_name_effective: "", explicit_name: false, peers: [] } }));
    render(<DhcpKeaHa {...props(true)} />);
    expect(await screen.findByText("network.dhcp.keaHa.off")).toBeInTheDocument();
    expect(screen.queryByTestId("dhcp-kea-ha-settings")).toBeNull();
  });

  it("says unreadable, never 'off', when the settings could not be read, and shows an error line when the call fails", async () => {
    getKeaHa.mockResolvedValue(node({ status: "unavailable", kea_ha: null }));
    const first = render(<DhcpKeaHa {...props(true)} />);
    expect(await screen.findByText("network.dhcp.keaHa.unavailable")).toBeInTheDocument();
    expect(screen.queryByText("network.dhcp.keaHa.off")).toBeNull();
    first.unmount();
    getKeaHa.mockRejectedValue(new Error("boom"));
    render(<DhcpKeaHa {...props(true)} />);
    expect(await screen.findByTestId("dhcp-kea-ha-error")).toBeInTheDocument();
  });
});

describe("KeaHaClusterRow", () => {
  const cluster = (findings: KeaHaCluster["findings"]): KeaHaCluster => ({ cluster_name: "ha", nodes: [], compared: ["fw-a", "fw-b"], unreachable: [], findings });

  it("lists the findings across the nodes with their details", async () => {
    getKeaHaCluster.mockResolvedValue(cluster([
      { id: "kea_ha.same_name", severity: "error", passed: false, params: { count: 1, items: [{ name: "host-a", nodes: ["fw-a", "fw-b"] }] } },
      { id: "kea_ha.lease_skew", severity: "info", passed: null, params: { reason: "no_samples" } },
    ]));
    render(<KeaHaClusterRow cluster="ha" />);
    const row = await screen.findByTestId("kea-ha-cluster");
    expect(getKeaHaCluster).toHaveBeenCalledWith("ha");
    expect(row).toHaveTextContent("network.dhcp.keaHa.checks.same_name.title");
    expect(row).toHaveTextContent("network.dhcp.keaHa.reason.no_samples");
  });

  it("shows nothing without findings (no HA) and nothing when the call fails", async () => {
    getKeaHaCluster.mockResolvedValue(cluster([]));
    const { container, unmount } = render(<KeaHaClusterRow cluster="ha" />);
    await waitFor(() => expect(getKeaHaCluster).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
    unmount();
    getKeaHaCluster.mockRejectedValue(new Error("x"));
    const again = render(<KeaHaClusterRow cluster="ha" />);
    await waitFor(() => expect(getKeaHaCluster).toHaveBeenCalledTimes(2));
    expect(again.container).toBeEmptyDOMElement();
  });
});
