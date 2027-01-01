import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import { DhcpPage } from "@/test/dhcp";
import { IscSection, LeasesCard } from "@/components/network/DhcpLeases";
import type { HostNetwork } from "@/lib/api";
import type { IscConfig, LeaseList, NetLease } from "@/lib/dhcp";
import { forgetPermissions } from "@/lib/usePermissions";

vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn(), replace: vi.fn() }) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

let held: string[];
const getDhcpLeases = vi.fn();
const getDhcpOverview = vi.fn();
const previewKeaLeaseDelete = vi.fn((..._a: unknown[]) => new Promise(() => {}));   // 1.46 K6: the dialog asks for its preview when it opens; it never answers here
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: true }),
    getDhcpLeases: (...a: unknown[]) => getDhcpLeases(...a),
    getDhcpOverview: (...a: unknown[]) => getDhcpOverview(...a),
    previewKeaLeaseDelete: (...a: unknown[]) => previewKeaLeaseDelete(...a),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    getDhcpUsage: () => Promise.resolve({ host_id: "h1", sampler_enabled: true, threshold_percent: 90, sampled_at: null, fresh: false, pools: [], leases_active: {} }),   // P2-08: the pool usage card only has to stay quiet here
    getKeaHa: () => Promise.resolve({ host_id: "h1", status: "ok", kea_ha: { enabled: false, this_server_name_effective: "", explicit_name: false, peers: [] }, findings: [] }),
    getDhcpChecks: () => Promise.resolve({ host_id: "h1", findings: [], backend: "dnsmasq", isc_status: "none", unavailable: [] }),   // WP-16: the checks card asks too
    listNetworkObjects: () => Promise.resolve({ available: true, columns: ["description"], rows: [] }),   // P2-14: the option cards list their objects
    getNetworkItem: () => Promise.resolve({}),   // P2-15: the card of the Kea settings reads them
  },
}));

const lease = (over: Partial<NetLease>): NetLease => ({
  backend: "dnsmasq", interface: "LAN", address: "192.0.2.10", mac: "00:00:5e:00:53:01", vendor: "", hostname: "host-a", expires_at: null, kind: "dynamic", online: null, reservation_ref: null, ...over,
});
const list = (rows: NetLease[], over: Partial<LeaseList> = {}): LeaseList => ({ rows, stats: { total: rows.length, shown: rows.length, truncated: 0, skipped: 0, inactive: 0 }, unavailable: [], ...over });
const two = list([lease({}), lease({ address: "192.0.2.20", hostname: "host-b", mac: "00:00:5e:00:53:02", kind: "static", interface: "DMZ", backend: "isc", online: true })]);

beforeEach(() => {
  forgetPermissions();
  setViewport(1440);
  getDhcpLeases.mockReset();
  getDhcpLeases.mockResolvedValue(two);
  getDhcpOverview.mockReset();
  window.localStorage.clear();
  window.sessionStorage.clear();
});

describe("LeasesCard", () => {
  it("is not rendered and not requested without hosts.leases", async () => {
    held = ["hosts.read"];
    render(<LeasesCard hostId="h1" />);
    await new Promise((r) => setTimeout(r, 30));
    expect(screen.queryByTestId("dhcp-leases")).toBeNull();
    expect(getDhcpLeases).not.toHaveBeenCalled();
  });

  it("shows and asks for the table with hosts.leases", async () => {
    held = ["hosts.read", "hosts.leases"];
    render(<LeasesCard hostId="h1" />);
    expect(await screen.findByText("00:00:5e:00:53:01")).toBeInTheDocument();
    expect(screen.getByText("host-b")).toBeInTheDocument();
    expect(getDhcpLeases).toHaveBeenCalledTimes(1);
    expect(getDhcpLeases).toHaveBeenCalledWith("h1");
    expect(screen.getByText("network.dhcp.leases.online")).toBeInTheDocument();
  });

  it("filters in the browser: the text is never sent to the server", async () => {
    held = ["hosts.leases"];
    render(<LeasesCard hostId="h1" />);
    await screen.findByText("host-a");
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "host-b" } });
    expect(screen.queryByText("host-a")).toBeNull();
    expect(screen.getByText("host-b")).toBeInTheDocument();
    expect(getDhcpLeases).toHaveBeenCalledTimes(1);
    expect(getDhcpLeases.mock.calls.flat().join(" ")).not.toContain("host-b");
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "no-such-device" } });
    expect(screen.getByText("network.dhcp.leases.noMatch")).toBeInTheDocument();
  });

  it("reads again on Refresh and shows the refusal of the server (the 10 second throttle)", async () => {
    held = ["hosts.leases"];
    render(<LeasesCard hostId="h1" />);
    await screen.findByText("host-a");
    getDhcpLeases.mockRejectedValueOnce(new Error("throttled"));
    fireEvent.click(screen.getByRole("button", { name: /common.refresh/ }));
    expect(await screen.findByTestId("dhcp-leases-error")).toBeInTheDocument();
    expect(getDhcpLeases).toHaveBeenCalledTimes(2);
    getDhcpLeases.mockResolvedValueOnce(list([lease({ address: "192.0.2.30", hostname: "host-c" })]));
    fireEvent.click(screen.getByRole("button", { name: /common.refresh/ }));
    expect(await screen.findByText("host-c")).toBeInTheDocument();
    expect(screen.queryByTestId("dhcp-leases-error")).toBeNull();
  });

  it("says when a service could not be read or the table was cut", async () => {
    held = ["hosts.leases"];
    getDhcpLeases.mockResolvedValue(list([lease({})], { unavailable: ["kea"], stats: { total: 5000, shown: 1, truncated: 1, skipped: 2, inactive: 0 } }));
    render(<LeasesCard hostId="h1" />);
    expect(await screen.findByTestId("dhcp-leases-unavailable")).toBeInTheDocument();
    expect(screen.getByTestId("dhcp-leases-truncated")).toBeInTheDocument();
  });

  it("shows the empty text for a firewall without leases", async () => {
    held = ["hosts.leases"];
    getDhcpLeases.mockResolvedValue(list([]));
    render(<LeasesCard hostId="h1" />);
    expect(await screen.findByText("network.dhcp.leases.empty")).toBeInTheDocument();
  });

  it("keeps nothing in the browser storage and drops the table when it goes away", async () => {
    held = ["hosts.leases"];
    const view = render(<LeasesCard hostId="h1" />);
    await screen.findByText("host-a");
    expect(JSON.stringify({ ...window.localStorage })).not.toContain("00:00:5e");
    expect(JSON.stringify({ ...window.sessionStorage })).not.toContain("00:00:5e");
    view.unmount();
    expect(screen.queryByText("host-a")).toBeNull();
  });
});

describe("LeasesCard: sorting", () => {
  const mixed = list([
    lease({ address: "2001:db8::100", hostname: "host-d", mac: "00:00:5e:00:53:1a" }),
    lease({ address: "192.0.2.100", hostname: "host-a", mac: "00:00:5e:00:53:09" }),
    lease({ address: "2001:db8::9", hostname: "host-c", mac: "00:00:5e:00:53:0b" }),
    lease({ address: "192.0.2.20", hostname: "", mac: "00:00:5e:00:53:0a" }),
  ]);
  const column = () => screen.getAllByRole("rowheader").map((c) => c.textContent);
  const sortBy = (name: RegExp) => fireEvent.click(within(screen.getByRole("columnheader", { name })).getByRole("button"));

  it("keeps the order of the server, and sorts addresses and MAC addresses by value on request", async () => {
    held = ["hosts.leases"];
    getDhcpLeases.mockResolvedValue(mixed);
    render(<LeasesCard hostId="h1" />);
    await screen.findByText("host-a");
    expect(column()).toEqual(["2001:db8::100", "192.0.2.100", "2001:db8::9", "192.0.2.20"]);
    sortBy(/col\.address/);
    expect(column()).toEqual(["192.0.2.20", "192.0.2.100", "2001:db8::9", "2001:db8::100"]);
    sortBy(/col\.mac/);
    expect(column()).toEqual(["192.0.2.100", "192.0.2.20", "2001:db8::9", "2001:db8::100"]);
    sortBy(/col\.hostname/);
    expect(column()).toEqual(["192.0.2.100", "2001:db8::9", "2001:db8::100", "192.0.2.20"]);   // no name: last
  });
});

describe("LeasesCard: taking over a lease as a reservation (WP-18)", () => {
  const network = { kea_subnets: [{ uuid: "s-1", subnet: "192.0.2.0/24" }] } as never;
  const adopt = () => screen.queryAllByRole("button", { name: /network.dhcp.leases.adopt/ });

  it("a dynamic dnsmasq lease opens the change dialog (an add of a host) with its values; nothing else happens", async () => {
    held = ["hosts.leases"];
    getDhcpLeases.mockResolvedValue(list([lease({})]));
    const onChange = vi.fn();
    render(<LeasesCard hostId="h1" network={network} onChange={onChange} readOnly={false} />);
    fireEvent.click(await screen.findByRole("button", { name: /network.dhcp.leases.adopt/ }));
    expect(onChange).toHaveBeenCalledTimes(1);
    expect(onChange).toHaveBeenCalledWith({ kind: "dhcp_host", action: "add", preset: { ip: "192.0.2.10", hwaddr: "00:00:5e:00:53:01", host: "host-a" } });
  });

  it("a Kea lease becomes a reservation in the subnet its address lies in", async () => {
    held = ["hosts.leases"];
    getDhcpLeases.mockResolvedValue(list([lease({ backend: "kea", address: "192.0.2.77", hostname: "" })]));
    const onChange = vi.fn();
    render(<LeasesCard hostId="h1" network={network} onChange={onChange} readOnly={false} />);
    fireEvent.click(await screen.findByRole("button", { name: /network.dhcp.leases.adopt/ }));
    expect(onChange).toHaveBeenCalledWith({ kind: "kea_reservation", action: "add", preset: { subnet: "s-1", ip_address: "192.0.2.77", hw_address: "00:00:5e:00:53:01" } });
  });

  it("is offered for none of: a static lease, an ISC lease, a Kea address in no subnet, a lease without MAC address", async () => {
    held = ["hosts.leases"];
    getDhcpLeases.mockResolvedValue(list([
      lease({ kind: "static", address: "192.0.2.11" }), lease({ backend: "isc", address: "192.0.2.12" }),
      lease({ backend: "kea", address: "203.0.113.5" }), lease({ mac: "", address: "192.0.2.13" }),
    ]));
    render(<LeasesCard hostId="h1" network={network} onChange={vi.fn()} readOnly={false} />);
    await screen.findByText("192.0.2.11");
    expect(adopt()).toHaveLength(0);
  });

  it("is not offered to a read-only account, nor without the page's change handler", async () => {
    held = ["hosts.leases"];
    getDhcpLeases.mockResolvedValue(list([lease({})]));
    const view = render(<LeasesCard hostId="h1" network={network} onChange={vi.fn()} readOnly />);
    await screen.findByText("host-a");
    expect(adopt()).toHaveLength(0);
    view.unmount();
    render(<LeasesCard hostId="h1" />);
    await screen.findByText("host-a");
    expect(adopt()).toHaveLength(0);
  });
});

describe("LeasesCard: forgetting a Kea lease (1.46 K6)", () => {
  // a destructive row action sits in the "..." menu, never next to the main actions
  const forget = () => {
    for (const trigger of screen.queryAllByRole("button", { name: "common.moreActions" })) fireEvent.click(trigger);
    return screen.queryAllByRole("menuitem", { name: /network.dhcp.leases.forget/ });
  };
  const keaLease = (over: Partial<NetLease> = {}) => lease({ backend: "kea", address: "192.0.2.77", hostname: "", ...over });

  it("is offered for a Kea lease to an account that may operate, and opens the dialog for exactly that address", async () => {
    held = ["hosts.leases", "hosts.operate"];
    getDhcpLeases.mockResolvedValue(list([keaLease()]));
    render(<LeasesCard hostId="h1" hostName="fw-a" readOnly={false} />);
    await screen.findByText("192.0.2.77");
    const items = forget();
    expect(items).toHaveLength(1);
    fireEvent.click(items[0]);
    await screen.findByTestId("lease-forget-dialog");
    expect(previewKeaLeaseDelete).toHaveBeenCalledWith("h1", "192.0.2.77");
  });

  it("is offered for none of: a dnsmasq or ISC lease, a read-only page, an account without hosts.operate, a card that does not know the firewall's name", async () => {
    held = ["hosts.leases", "hosts.operate"];
    getDhcpLeases.mockResolvedValue(list([lease({ address: "192.0.2.11" }), lease({ backend: "isc", address: "192.0.2.12" })]));
    const first = render(<LeasesCard hostId="h1" hostName="fw-a" readOnly={false} />);
    await screen.findByText("192.0.2.11");
    expect(forget()).toHaveLength(0);
    first.unmount();
    getDhcpLeases.mockResolvedValue(list([keaLease()]));
    const readOnly = render(<LeasesCard hostId="h1" hostName="fw-a" readOnly />);
    await screen.findByText("192.0.2.77");
    expect(forget()).toHaveLength(0);
    readOnly.unmount();
    const noName = render(<LeasesCard hostId="h1" readOnly={false} />);
    await screen.findByText("192.0.2.77");
    expect(forget()).toHaveLength(0);
    noName.unmount();
    held = ["hosts.leases"];
    forgetPermissions();
    render(<LeasesCard hostId="h1" hostName="fw-a" readOnly={false} />);
    await screen.findByText("192.0.2.77");
    expect(forget()).toHaveLength(0);
  });
});

describe("IscSection", () => {
  const isc: IscConfig = {
    staticmaps_hidden: false,
    interfaces: [{ if_: "lan", enabled: true, range_from: "192.0.2.100", range_to: "192.0.2.199", default_lease: 7200, max_lease: 86400, domain: "example.test", dns_servers: ["192.0.2.1"], gateway: "192.0.2.1",
      staticmaps: [{ mac: "00:00:5e:00:53:63", ipaddr: "192.0.2.50", hostname: "host-d", description: "Printer", own_dns: false }] }],
  };

  it("is not rendered when there is no ISC", () => {
    const { container } = render(<IscSection isc={null} status="none" />);
    expect(container).toBeEmptyDOMElement();
  });

  it("shows ranges and static assignments, read only", () => {
    render(<IscSection isc={isc} status="ok" />);
    expect(screen.getByRole("heading", { name: "network.dhcp.isc.title" })).toBeInTheDocument();
    expect(screen.getByText("192.0.2.100 – 192.0.2.199")).toBeInTheDocument();
    expect(screen.getByText("00:00:5e:00:53:63")).toBeInTheDocument();
    expect(screen.getByText("host-d")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /network.row/ })).toBeNull();     // nothing to add, edit or delete
  });

  it("without hosts.leases the server leaves the assignments out and the section says so", () => {
    render(<IscSection isc={{ ...isc, staticmaps_hidden: true, interfaces: [{ ...isc.interfaces[0], staticmaps: [] }] }} status="ok" />);
    expect(screen.getByText("network.dhcp.isc.hidden")).toBeInTheDocument();
    expect(screen.queryByText("00:00:5e:00:53:63")).toBeNull();
  });

  it("explains a configuration that was read a moment ago or could not be read", () => {
    const { rerender } = render(<IscSection isc={null} status="throttled" />);
    expect(screen.getByText("network.dhcp.isc.throttled")).toBeInTheDocument();
    rerender(<IscSection isc={null} status="unavailable" />);
    expect(screen.getByText("network.dhcp.isc.unavailable")).toBeInTheDocument();
  });
});

describe("Netzwerk › DHCP with the lease card (Overview) and the ISC section (Assignments)", () => {
  const network: HostNetwork = {
    host_id: "h1", host_name: "fw", interfaces: [], vlans: [], vips: [], gateways: [], routes: [], dns_hosts: [], dhcp_hosts: [], kea_subnets: [], kea_reservations: [], dhcp_ranges: [],
    management_device: null, can_configure_interfaces: true, unavailable: [],
  };
  const state = { installed: true, enabled: true, running: true, interfaces: [] };

  it("shows the lease card and the ISC section for an account that holds hosts.leases", async () => {
    held = ["hosts.read", "hosts.leases"];
    getDhcpOverview.mockResolvedValue({ host_id: "h1", services: { backend: "isc", dnsmasq: { ...state, enabled: false }, kea: { ...state, enabled: false }, isc: state, unavailable: [] },
      isc: { staticmaps_hidden: false, interfaces: [] }, isc_status: "ok" });
    const overview = render(<DhcpPage network={network} readOnly />);
    expect(await screen.findByTestId("dhcp-leases")).toBeInTheDocument();
    expect(screen.queryByTestId("dhcp-isc")).toBeNull();      // the ISC configuration is on Assignments
    overview.unmount();
    render(<DhcpPage network={network} readOnly sub="assignments" />);
    expect(await screen.findByTestId("dhcp-isc")).toBeInTheDocument();
    expect(screen.queryByTestId("dhcp-leases")).toBeNull();
  });

  it("shows neither the lease card nor a request for it to an account without the permission", async () => {
    held = ["hosts.read"];
    getDhcpOverview.mockResolvedValue({ host_id: "h1", services: { backend: "dnsmasq", dnsmasq: state, kea: { ...state, enabled: false }, isc: { ...state, installed: false, enabled: false }, unavailable: [] } });
    render(<DhcpPage network={network} readOnly />);
    await waitFor(() => expect(getDhcpOverview).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 30));
    expect(screen.queryByTestId("dhcp-leases")).toBeNull();
    expect(screen.queryByTestId("dhcp-isc")).toBeNull();
    expect(getDhcpLeases).not.toHaveBeenCalled();
  });
});
