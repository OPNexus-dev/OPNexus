import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DhcpKeaHa } from "@/components/network/DhcpKeaHa";
import { DhcpKeaHaState } from "@/components/network/DhcpKeaHaState";
import { KeaHaClusterRow } from "@/components/network/KeaHaClusterRow";
import type { HostNetwork } from "@/lib/api";
import type { DhcpServices, KeaHaCluster, KeaHaNode, KeaHaState } from "@/lib/dhcp";

const getKeaHa = vi.fn();
const getKeaHaCluster = vi.fn();
const getKeaHaState = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: {
    getKeaHa: (...a: unknown[]) => getKeaHa(...a),
    getKeaHaCluster: (...a: unknown[]) => getKeaHaCluster(...a),
    getKeaHaState: (...a: unknown[]) => getKeaHaState(...a),
    me: () => Promise.resolve({ authenticated: true, permissions: [] }),      // the sync button of the HA card asks what the account may do (1.45 K3)
  },
}));

const st = (over: Partial<KeaHaState> = {}): KeaHaState => ({
  host_id: "h1", status: "ok", ha_enabled: true, state: "hot-standby", partner_state: "ready", changed_at: "2026-12-14T22:44:01", local_dhcp: "on",
  partner_interrupted: false, interrupted_since: null, interrupted_seconds: null, service: "running", recent: [], config_failed: false, truncated: false, findings: [], ...over,
});

beforeEach(() => {
  getKeaHa.mockReset();
  getKeaHaCluster.mockReset();
  getKeaHaState.mockReset();
});

describe("DhcpKeaHaState", () => {
  it("shows the state, the partner, the last change and says the times are the firewall's clock", async () => {
    getKeaHaState.mockResolvedValue(st({ recent: [
      { at: "2026-12-14T22:44:01", kind: "transition", from_state: "ready", to_state: "hot-standby", partner_state: "ready" },
      { at: "2026-12-14T22:43:27", kind: "restart", from_state: null, to_state: "waiting", partner_state: null },
    ] }));
    render(<DhcpKeaHaState hostId="h1" />);
    const facts = await screen.findByTestId("kea-ha-state-facts");
    expect(getKeaHaState).toHaveBeenCalledWith("h1");
    expect(facts).toHaveTextContent("dhcp.kea.state.word.hot-standby");
    expect(facts).toHaveTextContent("dhcp.kea.state.word.ready");
    expect(facts).toHaveTextContent("2026-12-14 22:44:01");
    expect(facts).toHaveTextContent("dhcp.kea.state.dhcp_on");
    expect(screen.getByText("dhcp.kea.state.clock")).toBeInTheDocument();
    expect(screen.getByTestId("kea-ha-state-recent")).toHaveTextContent("dhcp.kea.state.restarted");
    expect(screen.queryByTestId("kea-ha-state-interrupted")).toBeNull();
    expect(screen.queryByTestId("kea-ha-state-single-node")).toBeNull();
  });

  it("shows since when the partner is cut off, and the check with its remedy", async () => {
    getKeaHaState.mockResolvedValue(st({
      state: "partner-down", partner_state: "undefined", partner_interrupted: true, interrupted_since: "2026-12-14T22:37:42", interrupted_seconds: 400, local_dhcp: "off",
      findings: [{ id: "dhcp.kea_single_node", severity: "warning", passed: false, params: { state: "partner-down", since: "2026-12-14T22:37:42", dhcp: "off", partner_in_opnexus: false } }],
    }));
    render(<DhcpKeaHaState hostId="h1" nodeName="fw-a" />);
    expect(await screen.findByTestId("kea-ha-state-interrupted")).toHaveTextContent("2026-12-14 22:37:42");
    expect(screen.getByText("dhcp.kea.state.title: fw-a")).toBeInTheDocument();
    const found = screen.getByTestId("kea-ha-state-single-node");
    expect(found).toHaveTextContent("dhcp.kea.state.single_node.title");
    expect(found).toHaveTextContent("dhcp.kea.state.single_node.dhcpOff");
    expect(found).toHaveTextContent("dhcp.kea.state.single_node.notRegistered");
  });

  it("says unknown, never fine, when the log holds no line, and names the missing right", async () => {
    getKeaHaState.mockResolvedValue(st({ state: "unknown", partner_state: "unknown", changed_at: null, local_dhcp: "unknown", truncated: true,
      findings: [{ id: "dhcp.kea_single_node", severity: "warning", passed: null, params: { reason: "no_state_line" } }] }));
    const first = render(<DhcpKeaHaState hostId="h1" />);
    expect(await screen.findByTestId("kea-ha-state-unknown")).toHaveTextContent("dhcp.kea.state.truncated");
    expect(screen.getByTestId("kea-ha-state-undecided")).toHaveTextContent("dhcp.kea.state.reason.no_state_line");
    expect(screen.queryByText("dhcp.kea.state.word.hot-standby")).toBeNull();
    first.unmount();
    getKeaHaState.mockResolvedValue(st({ status: "forbidden", state: "unknown" }));
    render(<DhcpKeaHaState hostId="h1" />);
    expect(await screen.findByTestId("kea-ha-state-forbidden")).toHaveTextContent("dhcp.kea.state.forbidden");
    expect(screen.queryByTestId("kea-ha-state-facts")).toBeNull();
  });

  it("is silent for a firewall without Kea or with HA off, and shows an error line when the call fails", async () => {
    getKeaHaState.mockResolvedValue(st({ ha_enabled: false }));
    const first = render(<DhcpKeaHaState hostId="h1" />);
    await waitFor(() => expect(getKeaHaState).toHaveBeenCalled());
    await waitFor(() => expect(first.container).toBeEmptyDOMElement());
    first.unmount();
    getKeaHaState.mockRejectedValue(new Error("boom"));
    render(<DhcpKeaHaState hostId="h1" />);
    expect(await screen.findByTestId("kea-ha-state-error")).toBeInTheDocument();
  });

  it("says the HA configuration failed, and not that the log holds no line", async () => {
    getKeaHaState.mockResolvedValue(st({ state: "unknown", partner_state: "unknown", changed_at: null, config_failed: true }));
    render(<DhcpKeaHaState hostId="h1" />);
    expect(await screen.findByTestId("kea-ha-state-config-failed")).toHaveTextContent("dhcp.kea.state.configFailed");
    expect(screen.queryByTestId("kea-ha-state-unknown")).toBeNull();
  });

  it("a stopped Kea has no pair state", async () => {
    getKeaHaState.mockResolvedValue(st({ state: "unknown", service: "stopped", local_dhcp: "off" }));
    render(<DhcpKeaHaState hostId="h1" />);
    expect(await screen.findByText("dhcp.kea.state.serviceOff")).toBeInTheDocument();
    expect(screen.queryByTestId("kea-ha-state-unknown")).toBeNull();
  });
});

describe("where it sits", () => {
  const state = (installed: boolean | null) => ({ installed, enabled: installed, running: installed, interfaces: [] });
  const services = (kea: boolean | null): DhcpServices => ({ backend: "kea", dnsmasq: state(false), kea: state(kea), isc: state(false), unavailable: [] });
  const network = { host_id: "h1", host_name: "fw" } as unknown as HostNetwork;
  const haNode = (enabled: boolean): KeaHaNode => ({ host_id: "h1", status: "ok", findings: [], kea_ha: { enabled, this_server_name_effective: "host-a", explicit_name: true, peers: [] } });

  it("the Kea HA card shows it only with HA on", async () => {
    getKeaHa.mockResolvedValue(haNode(true));
    getKeaHaState.mockResolvedValue(st());
    const first = render(<DhcpKeaHa network={network} onChange={vi.fn()} readOnly={false} services={services(true)} />);
    expect(await screen.findByTestId("kea-ha-state-facts")).toBeInTheDocument();
    first.unmount();
    getKeaHaState.mockClear();
    getKeaHa.mockResolvedValue(haNode(false));
    render(<DhcpKeaHa network={network} onChange={vi.fn()} readOnly={false} services={services(true)} />);
    expect(await screen.findByText("network.dhcp.keaHa.off")).toBeInTheDocument();
    expect(getKeaHaState).not.toHaveBeenCalled();
  });

  it("marks the state as not current while a setup is saved and not applied, and not otherwise (1.46)", async () => {
    getKeaHaState.mockResolvedValue(st());
    const saved = { batch_id: "b-1", saved_at: "2026-12-15T10:00:00Z", label: "Set up Kea HA" };
    getKeaHa.mockResolvedValue({ ...haNode(true), saved_batch: saved });
    const first = render(<DhcpKeaHa network={network} onChange={vi.fn()} readOnly={false} services={services(true)} />);
    expect(await screen.findByTestId("kea-ha-state-stale")).toHaveTextContent("dhcp.kea.state.stale");
    first.unmount();
    getKeaHa.mockResolvedValue({ ...haNode(true), saved_batch: null });
    render(<DhcpKeaHa network={network} onChange={vi.fn()} readOnly={false} services={services(true)} />);
    expect(await screen.findByTestId("kea-ha-state-facts")).toBeInTheDocument();
    expect(screen.queryByTestId("kea-ha-state-stale")).toBeNull();
  });

  it("the cluster row marks the state of a node with a saved setup as not current", async () => {
    const node = (id: string, name: string, saved: boolean) => ({ host_id: id, host_name: name, status: "ok" as const, kea_ha: { enabled: true, this_server_name_effective: name, explicit_name: true, peers: [] },
      saved_batch: saved ? { batch_id: "b-1", saved_at: "2026-12-15T10:00:00Z", label: "x" } : null });
    getKeaHaCluster.mockResolvedValue({ cluster_name: "ha", nodes: [node("a", "fw-a", true), node("b", "fw-b", false)], compared: ["fw-a", "fw-b"], unreachable: [], findings: [] } as KeaHaCluster);
    getKeaHaState.mockImplementation((id: string) => Promise.resolve(st({ host_id: id })));
    render(<KeaHaClusterRow cluster="ha" />);
    await screen.findAllByTestId("kea-ha-state-facts");
    expect(screen.getAllByTestId("kea-ha-state-stale")).toHaveLength(1);
  });

  it("the cluster row shows the state of every node with HA on, also when the comparison itself has nothing to say", async () => {
    const node = (id: string, name: string, enabled: boolean) => ({ host_id: id, host_name: name, status: "ok" as const, kea_ha: { enabled, this_server_name_effective: name, explicit_name: true, peers: [] } });
    const cluster: KeaHaCluster = { cluster_name: "ha", nodes: [node("a", "fw-a", true), node("b", "fw-b", false)], compared: ["fw-a"], unreachable: ["fw-b"], findings: [] };
    getKeaHaCluster.mockResolvedValue(cluster);
    getKeaHaState.mockResolvedValue(st({ host_id: "a" }));
    render(<KeaHaClusterRow cluster="ha" />);
    expect(await screen.findByText("dhcp.kea.state.title: fw-a")).toBeInTheDocument();
    expect(screen.queryByText("dhcp.kea.state.title: fw-b")).toBeNull();
    await waitFor(() => expect(getKeaHaState).toHaveBeenCalledTimes(1));      // the card is there before its request is out (busy machine)
    expect(getKeaHaState).toHaveBeenCalledWith("a");
    expect(screen.queryByTestId("kea-ha-state-partner-live")).toBeNull();      // the other node has no HA here: nothing to show as its state
  });

  it("with two nodes the cluster row shows the other node's own state as the partner, next to the value of the last change", async () => {
    const node = (id: string, name: string) => ({ host_id: id, host_name: name, status: "ok" as const, kea_ha: { enabled: true, this_server_name_effective: name, explicit_name: true, peers: [] } });
    getKeaHaCluster.mockResolvedValue({ cluster_name: "ha", nodes: [node("a", "fw-a"), node("b", "fw-b")], compared: ["fw-a", "fw-b"], unreachable: [], findings: [] } as KeaHaCluster);
    // fw-b logged "partner ready" at its last change, but fw-a is hot standby since
    getKeaHaState.mockImplementation((id: string) => Promise.resolve(id === "a" ? st({ host_id: "a", state: "hot-standby", partner_state: "ready" }) : st({ host_id: "b", state: "hot-standby", partner_state: "ready" })));
    render(<KeaHaClusterRow cluster="ha" />);
    const live = await screen.findAllByTestId("kea-ha-state-partner-live");
    expect(live).toHaveLength(2);
    for (const l of live) expect(l).toHaveTextContent("dhcp.kea.state.word.hot-standby");
    expect(screen.getAllByText("dhcp.kea.state.partnerLive")).toHaveLength(2);
    expect(screen.getAllByText("dhcp.kea.state.partner")).toHaveLength(2);
  });
});
