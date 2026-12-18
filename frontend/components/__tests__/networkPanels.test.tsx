import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import { DhcpPanel } from "@/components/network/DhcpPanel";
import type { HostNetwork } from "@/lib/api";
import type { DhcpServices, DhcpServiceState } from "@/lib/dhcp";

const getDhcpOverview = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({ ...(await importOriginal<typeof import("@/lib/api")>()), api: { getDhcpUsage: () => Promise.resolve({ host_id: "h1", sampler_enabled: true, threshold_percent: 90, sampled_at: null, fresh: false, pools: [], leases_active: {} }), getKeaHa: () => Promise.resolve({ host_id: "h1", status: "ok", kea_ha: { enabled: false, this_server_name_effective: "", explicit_name: false, peers: [] }, findings: [] }), getDhcpOverview: (...a: unknown[]) => getDhcpOverview(...a), listNetworkObjects: () => Promise.resolve({ available: true, columns: ["description"], rows: [] }), getNetworkItem: () => Promise.resolve({}), getDhcpChecks: () => Promise.resolve({ host_id: "h1", findings: [], backend: "dnsmasq", isc_status: "none", unavailable: [] }), me: () => Promise.resolve({ authenticated: true, role: "read_only", permissions: ["hosts.read"] }) } }));   // WP-14: the lease card asks what the account holds

const state = (enabled: boolean | null, installed: boolean | null = true): DhcpServiceState => ({ installed, enabled, running: enabled, interfaces: [] });
const overview = (over: Partial<DhcpServices> = {}): { host_id: string; services: DhcpServices } => ({
  host_id: "h1", services: { backend: "dnsmasq", dnsmasq: state(true), kea: state(false), isc: state(false, false), unavailable: [], ...over },
});

// The DHCP panel moved out of app/network/[tab]/page.tsx (1.44, WP-00) without a visible change: what the page showed before is pinned here.
// (The DNS panel has its own tests since WP-12b: dnsPanel.test.tsx.)
const base: HostNetwork = {
  host_id: "h1", host_name: "fw", interfaces: [], vlans: [], vips: [], gateways: [], routes: [],
  dns_hosts: [], dhcp_hosts: [], kea_subnets: [], kea_reservations: [], dhcp_ranges: [],
  management_device: null, can_configure_interfaces: true, unavailable: [],
};
const full: HostNetwork = {
  ...base,
  dns_hosts: [
    { uuid: "d1", hostname: "host-a", domain: "example.test", record_type: "A", server: "192.0.2.10", enabled: true, description: "web" },
    { uuid: "d2", hostname: "host-c", domain: "example.test", record_type: "TXT", server: "", enabled: false, description: "" },
  ],
  dhcp_hosts: [{ uuid: "h1", host: "host-a", domain: "example.test", ip: "192.0.2.50", hwaddr: "00:00:5e:00:53:01", lease_time: "", description: "printer" }],
  kea_subnets: [{ uuid: "s1", subnet: "192.0.2.0/24", pools: "192.0.2.100-192.0.2.199", routers: "192.0.2.1", dns_servers: "", description: "" }],
  dhcp_ranges: [{ uuid: "g1", interface: "lan", start_addr: "198.51.100.41", end_addr: "198.51.100.245", subnet_mask: "", lease_time: "", domain: "", nosync: true, description: "" }],
  kea_reservations: [{ uuid: "r1", subnet: "s1", ip_address: "192.0.2.60", hw_address: "00:00:5e:00:53:02", hostname: "host-b", description: "" }],
};

describe("DhcpPanel", () => {
  beforeEach(() => {
    setViewport(1440);
    getDhcpOverview.mockReset();
    getDhcpOverview.mockResolvedValue(overview());
  });

  it("shows the four sections with their rows", async () => {
    render(<DhcpPanel network={full} onChange={vi.fn()} readOnly={false} />);
    expect(screen.getByRole("heading", { name: "network.dhcp.dnsmasqRanges" })).toBeInTheDocument();
    expect(screen.getByText("198.51.100.41 – 198.51.100.245")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "network.dhcp.dnsmasq" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "network.dhcp.keaSubnets" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "network.dhcp.keaReservations" })).toBeInTheDocument();
    expect(screen.getByText("host-a.example.test")).toBeInTheDocument();
    expect(screen.getByText("192.0.2.100-192.0.2.199")).toBeInTheDocument();
    expect(screen.getByText("192.0.2.60")).toBeInTheDocument();
    await screen.findByText("network.dhcp.service.dnsmasq");   // let the service bar settle
  });

  it("gives each Kea subnet a row action DDNS that opens the DDNS dialog of that subnet (1.46 V2a), disabled for a reader", async () => {
    const onChange = vi.fn();
    const view = render(<DhcpPanel network={full} onChange={onChange} readOnly={false} />);
    fireEvent.click(screen.getByRole("button", { name: /network.dhcp.ddnsRow/ }));
    expect(onChange).toHaveBeenCalledWith({ kind: "kea_subnet_ddns", action: "set", uuid: "s1" });
    expect(onChange).not.toHaveBeenCalledWith(expect.objectContaining({ kind: "kea_subnet", action: "set" }));
    await screen.findByText("network.dhcp.service.dnsmasq");
    view.unmount();
    render(<DhcpPanel network={full} onChange={vi.fn()} readOnly />);
    expect(screen.getByRole("button", { name: /network.dhcp.ddnsRow/ })).toBeDisabled();
    await screen.findByText("network.dhcp.service.dnsmasq");
  });

  it("opens an add dialog per section with the kind of that section", async () => {
    const onChange = vi.fn();
    render(<DhcpPanel network={base} onChange={onChange} readOnly={false} />);
    const add = screen.getAllByRole("button", { name: /network.rowAdd/ });
    expect(add).toHaveLength(11);         // the four tables, then the five lists of own options, boot entries, tags (P2-14) and the HA peers (1.45 K1), then the two of the DHCP relay (1.46 V3a); their dialogs are tested apart
    add.slice(0, 4).forEach((button) => fireEvent.click(button));
    expect(onChange.mock.calls.map((c) => c[0])).toEqual([
      { kind: "dhcp_host", action: "add" }, { kind: "dhcp_range", action: "add" }, { kind: "kea_subnet", action: "add" }, { kind: "kea_reservation", action: "add" },
    ]);
    await screen.findByText("network.dhcp.service.dnsmasq");
  });

  it("disables the add buttons for a read-only account", async () => {
    render(<DhcpPanel network={base} onChange={vi.fn()} readOnly />);
    for (const button of screen.getAllByRole("button", { name: /network.rowAdd/ })) expect(button).toBeDisabled();
    await screen.findByText("network.dhcp.service.dnsmasq");
  });
});

describe("DhcpPanel service bar (WP-11)", () => {
  beforeEach(() => {
    setViewport(1440);
    getDhcpOverview.mockReset();
  });

  it("names the active service and asks the firewall of the network on screen", async () => {
    getDhcpOverview.mockResolvedValue(overview());
    render(<DhcpPanel network={full} onChange={vi.fn()} readOnly={false} />);
    expect(await screen.findByText("network.dhcp.service.dnsmasq")).toBeInTheDocument();
    expect(getDhcpOverview).toHaveBeenCalledWith("h1");
    expect(screen.queryByText("network.dhcp.service.kea")).not.toBeInTheDocument();
  });

  it("marks the sections of a switched-off service as having no effect, without hiding them", async () => {
    getDhcpOverview.mockResolvedValue(overview({ backend: "isc", dnsmasq: state(false), kea: state(false), isc: state(true) }));
    render(<DhcpPanel network={full} onChange={vi.fn()} readOnly={false} />);
    expect(await screen.findByText("network.dhcp.service.isc")).toBeInTheDocument();
    expect(screen.getAllByTestId("dhcp-off-dnsmasq")).toHaveLength(2);
    expect(screen.getAllByTestId("dhcp-off-kea")).toHaveLength(2);
    expect(screen.getAllByText("network.dhcp.serviceOff")).toHaveLength(4);
    expect(screen.getByText("host-a.example.test")).toBeInTheDocument();   // the rows stay visible
  });

  it("gives no verdict on a service that could not be read", async () => {
    getDhcpOverview.mockResolvedValue(overview({ backend: "unknown", dnsmasq: state(null, null), kea: state(false), isc: state(false, false), unavailable: ["dnsmasq"] }));
    render(<DhcpPanel network={full} onChange={vi.fn()} readOnly={false} />);
    expect(await screen.findByText("network.dhcp.backendUnknown")).toBeInTheDocument();
    expect(screen.getByText("network.dhcp.partlyUnreadable")).toBeInTheDocument();
    expect(screen.queryByTestId("dhcp-off-dnsmasq")).not.toBeInTheDocument();
    expect(screen.getAllByTestId("dhcp-off-kea")).toHaveLength(2);
  });

  it("says so when no service is active and when the detection fails, and the tables still work", async () => {
    getDhcpOverview.mockResolvedValue(overview({ backend: "none", dnsmasq: state(false), kea: state(false), isc: state(false, false) }));
    const view = render(<DhcpPanel network={full} onChange={vi.fn()} readOnly={false} />);
    expect(await screen.findByText("network.dhcp.backendNone")).toBeInTheDocument();
    view.unmount();
    getDhcpOverview.mockRejectedValue(new Error("down"));
    render(<DhcpPanel network={full} onChange={vi.fn()} readOnly={false} />);
    await waitFor(() => expect(screen.getByText("network.dhcp.detectFailed")).toBeInTheDocument());
    expect(screen.queryByTestId("dhcp-off-dnsmasq")).not.toBeInTheDocument();
    expect(screen.getByText("192.0.2.60")).toBeInTheDocument();
  });
});
