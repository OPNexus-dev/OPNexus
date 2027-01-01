import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import { DhcpPage } from "@/test/dhcp";
import type { HostNetwork } from "@/lib/api";
import type { DhcpServices, DhcpServiceState } from "@/lib/dhcp";

const getDhcpOverview = vi.fn();
const getKeaHa = vi.fn();
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn(), replace: vi.fn() }) }));
vi.mock("@/lib/api", async (importOriginal) => ({ ...(await importOriginal<typeof import("@/lib/api")>()), api: { getDhcpUsage: () => Promise.resolve({ host_id: "h1", sampler_enabled: true, threshold_percent: 90, sampled_at: null, fresh: false, pools: [], leases_active: {} }), getKeaHa: (...a: unknown[]) => getKeaHa(...a), getDhcpOverview: (...a: unknown[]) => getDhcpOverview(...a), listNetworkObjects: () => Promise.resolve({ available: true, columns: ["description"], rows: [] }), getNetworkItem: () => Promise.resolve({}), getDhcpChecks: () => Promise.resolve({ host_id: "h1", findings: [], backend: "dnsmasq", isc_status: "none", unavailable: [] }), me: () => Promise.resolve({ authenticated: true, role: "read_only", permissions: ["hosts.read"] }) } }));   // WP-14: the lease card asks what the account holds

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

describe("DhcpPanel (sub-pages)", () => {
  beforeEach(() => {
    setViewport(1440);
    getDhcpOverview.mockReset();
    getDhcpOverview.mockResolvedValue(overview());
    getKeaHa.mockReset().mockResolvedValue({ host_id: "h1", status: "ok", kea_ha: { enabled: false, this_server_name_effective: "", explicit_name: false, peers: [] }, findings: [] });
  });

  it("shows the four sections with their rows on Assignments", async () => {
    render(<DhcpPage network={full} onChange={vi.fn()} readOnly={false} sub="assignments" />);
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

  it("sorts the lists by address, network, host name and MAC address; the order of the firewall stays until asked", async () => {
    const host = (uuid: string, name: string, ip: string, hwaddr: string) => ({ uuid, host: name, domain: "", ip, hwaddr, lease_time: "", description: "" });
    const network: HostNetwork = {
      ...base,
      dhcp_hosts: [host("h1", "host-c", "2001:db8::100", "00:00:5e:00:53:1a"), host("h2", "host-a", "192.0.2.100", "00:00:5e:00:53:09"), host("h3", "host-b", "192.0.2.20,2001:db8::1", "00:00:5e:00:53:0a")],
      kea_subnets: ["2001:db8:10::/64", "192.0.2.0/24", "2001:db8:9::/64"].map((subnet, i) => ({ uuid: `s${i}`, subnet, pools: "", routers: "", dns_servers: "", description: "" })),
    };
    render(<DhcpPage network={network} onChange={vi.fn()} readOnly={false} sub="assignments" />);
    await screen.findByText("network.dhcp.service.dnsmasq");
    const table = (testId: string) => within(screen.getByTestId(testId));
    const names = (testId: string) => table(testId).getAllByRole("rowheader").map((c) => c.textContent);
    const sortBy = (testId: string, name: RegExp) => fireEvent.click(within(table(testId).getByRole("columnheader", { name })).getByRole("button"));
    expect(names("dhcp-dnsmasq-hosts")).toEqual(["host-c", "host-a", "host-b"]);
    sortBy("dhcp-dnsmasq-hosts", /field\.ip/);
    expect(names("dhcp-dnsmasq-hosts")).toEqual(["host-b", "host-a", "host-c"]);
    sortBy("dhcp-dnsmasq-hosts", /field\.hwaddr/);
    expect(names("dhcp-dnsmasq-hosts")).toEqual(["host-a", "host-b", "host-c"]);
    sortBy("dhcp-dnsmasq-hosts", /field\.host$/);
    expect(names("dhcp-dnsmasq-hosts")).toEqual(["host-a", "host-b", "host-c"]);
    expect(names("dhcp-kea-subnets")).toEqual(["2001:db8:10::/64", "192.0.2.0/24", "2001:db8:9::/64"]);
    sortBy("dhcp-kea-subnets", /field\.subnet/);
    expect(names("dhcp-kea-subnets")).toEqual(["192.0.2.0/24", "2001:db8:9::/64", "2001:db8:10::/64"]);
  });

  it("gives each Kea subnet a row action DDNS that opens the DDNS dialog of that subnet (1.46 V2a), disabled for a reader", async () => {
    const onChange = vi.fn();
    const view = render(<DhcpPage network={full} onChange={onChange} readOnly={false} sub="assignments" />);
    fireEvent.click(screen.getByRole("button", { name: /network.dhcp.ddnsRow/ }));
    expect(onChange).toHaveBeenCalledWith({ kind: "kea_subnet_ddns", action: "set", uuid: "s1" });
    expect(onChange).not.toHaveBeenCalledWith(expect.objectContaining({ kind: "kea_subnet", action: "set" }));
    await screen.findByText("network.dhcp.service.dnsmasq");
    view.unmount();
    render(<DhcpPage network={full} onChange={vi.fn()} readOnly sub="assignments" />);
    expect(screen.getByRole("button", { name: /network.dhcp.ddnsRow/ })).toBeDisabled();
    await screen.findByText("network.dhcp.service.dnsmasq");
  });

  it("opens an add dialog per section with the kind of that section", async () => {
    const onChange = vi.fn();
    render(<DhcpPage network={base} onChange={onChange} readOnly={false} sub="assignments" />);
    const add = screen.getAllByRole("button", { name: /network.rowAdd/ });
    expect(add).toHaveLength(4);         // the four tables of Assignments; the lists of options, HA peers and the relay have their own sub-pages (tested below)
    add.forEach((button) => fireEvent.click(button));
    expect(onChange.mock.calls.map((c) => c[0])).toEqual([
      { kind: "dhcp_host", action: "add" }, { kind: "dhcp_range", action: "add" }, { kind: "kea_subnet", action: "add" }, { kind: "kea_reservation", action: "add" },
    ]);
    await screen.findByText("network.dhcp.service.dnsmasq");
  });

  it("has the five lists of own options, boot entries and tags and the two of the relay on Service, and the HA peers on High availability (1.45 K1, 1.46 V3a)", async () => {
    const service = render(<DhcpPage network={base} sub="service" />);
    expect(screen.getAllByRole("button", { name: /network.rowAdd/ })).toHaveLength(6);   // four option lists (Kea, dnsmasq: options, boot, tags) + destinations and relays, while the services are not yet known
    await screen.findByText("network.dhcp.service.dnsmasq");
    service.unmount();
    getDhcpOverview.mockResolvedValue(overview({ backend: "kea", kea: state(true) }));
    render(<DhcpPage network={base} sub="ha" />);
    expect(await screen.findByTestId("dhcp-kea-peers")).toBeInTheDocument();
    expect(screen.getByTestId("dhcp-kea-peer-hint")).toBeInTheDocument();
  });

  it("disables the add buttons for a read-only account", async () => {
    const first = render(<DhcpPage network={base} onChange={vi.fn()} readOnly sub="assignments" />);
    for (const button of screen.getAllByRole("button", { name: /network.rowAdd/ })) expect(button).toBeDisabled();
    await screen.findByText("network.dhcp.service.dnsmasq");
    first.unmount();
    render(<DhcpPage network={base} onChange={vi.fn()} readOnly sub="service" />);
    for (const button of screen.getAllByRole("button", { name: /network.rowAdd/ })) expect(button).toBeDisabled();
    await screen.findByText("network.dhcp.service.dnsmasq");
  });

  it("says on High availability that there is none without Kea, and does not ask the firewall for it", async () => {
    getDhcpOverview.mockResolvedValue(overview({ kea: state(false, false) }));       // dnsmasq only, Kea not installed
    render(<DhcpPage network={base} sub="ha" />);
    expect(await screen.findByText("network.dhcp.keaHa.noKea")).toBeInTheDocument();
    expect(screen.queryByTestId("dhcp-kea-ha")).toBeNull();
    expect(screen.queryByTestId("dhcp-kea-peers")).toBeNull();
    expect(getKeaHa).not.toHaveBeenCalled();
  });

  it("says on High availability that it could not be read whether Kea is installed, instead of staying empty", async () => {
    getDhcpOverview.mockResolvedValue(overview({ kea: state(null, null) }));
    render(<DhcpPage network={base} sub="ha" />);
    expect(await screen.findByText("network.dhcp.keaHa.keaUnknown")).toBeInTheDocument();
    expect(getKeaHa).not.toHaveBeenCalled();
  });

  it("shows the overview first: the service bar, the checks, no table of the assignments", async () => {
    render(<DhcpPage network={full} />);
    expect(await screen.findByTestId("dhcp-checks")).toBeInTheDocument();
    expect(screen.getByTestId("dhcp-page-overview")).toHaveAccessibleName("network.subpages.dhcp.overview");
    expect(screen.queryByText("host-a.example.test")).toBeNull();
  });
});

describe("DhcpPanel service bar (WP-11)", () => {
  beforeEach(() => {
    setViewport(1440);
    getDhcpOverview.mockReset();
    getKeaHa.mockReset().mockResolvedValue({ host_id: "h1", status: "ok", kea_ha: { enabled: false, this_server_name_effective: "", explicit_name: false, peers: [] }, findings: [] });
  });

  it("names the active service and asks the firewall of the network on screen", async () => {
    getDhcpOverview.mockResolvedValue(overview());
    render(<DhcpPage network={full} onChange={vi.fn()} readOnly={false} />);
    expect(await screen.findByText("network.dhcp.service.dnsmasq")).toBeInTheDocument();
    expect(getDhcpOverview).toHaveBeenCalledWith("h1");
    expect(screen.queryByText("network.dhcp.service.kea")).not.toBeInTheDocument();
  });

  it("marks the sections of a switched-off service as having no effect, without hiding them", async () => {
    getDhcpOverview.mockResolvedValue(overview({ backend: "isc", dnsmasq: state(false), kea: state(false), isc: state(true) }));
    render(<DhcpPage network={full} onChange={vi.fn()} readOnly={false} sub="assignments" />);
    expect(await screen.findByText("network.dhcp.service.isc")).toBeInTheDocument();
    expect(screen.getAllByTestId("dhcp-off-dnsmasq")).toHaveLength(2);
    expect(screen.getAllByTestId("dhcp-off-kea")).toHaveLength(2);
    expect(screen.getAllByText("network.dhcp.serviceOff")).toHaveLength(4);
    expect(screen.getByText("host-a.example.test")).toBeInTheDocument();   // the rows stay visible
  });

  it("gives no verdict on a service that could not be read", async () => {
    getDhcpOverview.mockResolvedValue(overview({ backend: "unknown", dnsmasq: state(null, null), kea: state(false), isc: state(false, false), unavailable: ["dnsmasq"] }));
    render(<DhcpPage network={full} onChange={vi.fn()} readOnly={false} sub="assignments" />);
    expect(await screen.findByText("network.dhcp.backendUnknown")).toBeInTheDocument();
    expect(screen.getByText("network.dhcp.partlyUnreadable")).toBeInTheDocument();
    expect(screen.queryByTestId("dhcp-off-dnsmasq")).not.toBeInTheDocument();
    expect(screen.getAllByTestId("dhcp-off-kea")).toHaveLength(2);
  });

  it("says so when no service is active and when the detection fails, and the tables still work", async () => {
    getDhcpOverview.mockResolvedValue(overview({ backend: "none", dnsmasq: state(false), kea: state(false), isc: state(false, false) }));
    const view = render(<DhcpPage network={full} onChange={vi.fn()} readOnly={false} />);
    expect(await screen.findByText("network.dhcp.backendNone")).toBeInTheDocument();
    view.unmount();
    getDhcpOverview.mockRejectedValue(new Error("down"));
    render(<DhcpPage network={full} onChange={vi.fn()} readOnly={false} sub="assignments" />);
    await waitFor(() => expect(screen.getByText("network.dhcp.detectFailed")).toBeInTheDocument());
    expect(screen.queryByTestId("dhcp-off-dnsmasq")).not.toBeInTheDocument();
    expect(screen.getByText("192.0.2.60")).toBeInTheDocument();
  });
});
