import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import { DhcpChecksCard } from "@/components/network/DhcpChecks";
import { DhcpPage } from "@/test/dhcp";
import type { HostNetwork } from "@/lib/api";
import type { DhcpChecks, DhcpFinding } from "@/lib/dhcp";
import { forgetPermissions } from "@/lib/usePermissions";

const getDhcpChecks = vi.fn();
const router = { push: vi.fn(), replace: vi.fn() };
vi.mock("next/navigation", () => ({ useRouter: () => router }));
const getDhcpOverview = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: {
    me: () => Promise.resolve({ authenticated: true, role: "read_only", permissions: ["hosts.read"] }),
    getDhcpChecks: (...a: unknown[]) => getDhcpChecks(...a),
    listNetworkObjects: () => Promise.resolve({ available: true, columns: ["description"], rows: [] }), getNetworkItem: () => Promise.resolve({}),   // the option lists of P2-14 under the tables
    getDhcpOverview: (...a: unknown[]) => getDhcpOverview(...a),
    getDhcpUsage: () => Promise.resolve({ host_id: "h1", sampler_enabled: true, threshold_percent: 90, sampled_at: null, fresh: false, pools: [], leases_active: {} }),   // P2-08: the pool usage card only has to stay quiet here
    getKeaHa: () => Promise.resolve({ host_id: "h1", status: "ok", kea_ha: { enabled: false, this_server_name_effective: "", explicit_name: false, peers: [] }, findings: [] }),
  },
}));

const finding = (id: string, severity: DhcpFinding["severity"], passed: boolean | null, params: DhcpFinding["params"] = {}): DhcpFinding => ({ id, severity, passed, params });
const answer = (findings: DhcpFinding[]): DhcpChecks => ({ host_id: "h1", findings, backend: "dnsmasq", isc_status: "none", unavailable: [] });
const MIXED = answer([
  finding("dhcp.reservation_in_pool", "info", false, { count: 24, of: 24, items: [{ service: "isc", kind: "isc_staticmap", interface: "lan", address: "192.0.2.150" }] }),
  finding("dhcp.range_overlap", "error", false, { count: 1, items: [{ a: { service: "dnsmasq", kind: "dhcp_range", uuid: "g1", text: "192.0.2.10 - 192.0.2.50" }, b: { service: "kea", kind: "kea_subnet", uuid: "s1", text: "192.0.2.40 - 192.0.2.90" }, n: 2 }] }),
  finding("dhcp.reservation_lease_conflict", "warning", null, { reason: "needs_hosts_leases" }),
  finding("dhcp.duplicate_ip", "error", true, { count: 0 }),
]);

beforeEach(() => {
  forgetPermissions();
  setViewport(1440);
  getDhcpChecks.mockReset();
  getDhcpChecks.mockResolvedValue(MIXED);
  getDhcpOverview.mockReset();
  getDhcpOverview.mockResolvedValue({ host_id: "h1", services: { backend: "dnsmasq", dnsmasq: { installed: true, enabled: true, running: true, interfaces: [] }, kea: { installed: true, enabled: true, running: true, interfaces: [] }, isc: { installed: false, enabled: false, running: false, interfaces: [] }, unavailable: [] } });
});

describe("DhcpChecksCard", () => {
  it("lists what was found with its severity, the undecided check with its reason, and folds the passed ones", async () => {
    render(<DhcpChecksCard hostId="h1" onJump={vi.fn()} />);
    const found = await screen.findByTestId("dhcp-checks-found");
    const rows = within(found).getAllByTestId(/^dhcp-check-/);
    expect(rows.map((r) => r.getAttribute("data-testid"))).toEqual(["dhcp-check-range_overlap", "dhcp-check-reservation_in_pool"]);   // the error before the note
    expect(within(rows[0]).getByText("network.dhcp.checks.severity.error")).toBeInTheDocument();
    expect(within(rows[1]).getByText("network.dhcp.checks.severity.info")).toBeInTheDocument();
    expect(screen.getByTestId("dhcp-check-reservation_lease_conflict-reason")).toHaveTextContent("network.dhcp.checks.reason.needs_hosts_leases");
    const passed = screen.getByTestId("dhcp-checks-passed");
    expect(passed.tagName).toBe("DETAILS");
    expect(passed).toHaveTextContent("network.dhcp.checks.duplicate_ip.title");
    expect(getDhcpChecks).toHaveBeenCalledWith("h1");
  });

  it("says all fine when nothing was found and nothing is open", async () => {
    getDhcpChecks.mockResolvedValue(answer([finding("dhcp.duplicate_ip", "error", true)]));
    render(<DhcpChecksCard hostId="h1" onJump={vi.fn()} />);
    expect((await screen.findAllByText("network.dhcp.checks.allOk")).length).toBeGreaterThan(0);
    expect(screen.queryByTestId("dhcp-checks-found")).toBeNull();
  });

  it("Show hands the object of the item to the page, both objects of a pair", async () => {
    const onJump = vi.fn();
    render(<DhcpChecksCard hostId="h1" onJump={onJump} />);
    const overlap = await screen.findByTestId("dhcp-check-range_overlap");
    const buttons = within(overlap).getAllByRole("button", { name: /network.dhcp.checks.show/ });
    expect(buttons).toHaveLength(2);
    fireEvent.click(buttons[1]);
    expect(onJump).toHaveBeenCalledWith(expect.objectContaining({ service: "kea", uuid: "s1" }));
  });

  it("reads again on Refresh and when the page read the firewall again", async () => {
    const view = render(<DhcpChecksCard hostId="h1" reloadToken={1} onJump={vi.fn()} />);
    await screen.findByTestId("dhcp-checks-found");
    fireEvent.click(screen.getByRole("button", { name: /common.refresh/ }));
    await waitFor(() => expect(getDhcpChecks).toHaveBeenCalledTimes(2));
    view.rerender(<DhcpChecksCard hostId="h1" reloadToken={2} onJump={vi.fn()} />);
    await waitFor(() => expect(getDhcpChecks).toHaveBeenCalledTimes(3));
  });

  it("shows an error text instead of a table when the checks cannot be loaded", async () => {
    getDhcpChecks.mockRejectedValue(new Error("down"));
    render(<DhcpChecksCard hostId="h1" onJump={vi.fn()} />);
    expect(await screen.findByTestId("dhcp-checks-error")).toBeInTheDocument();
  });

  it("ISC next to Kea is a finding with two services and no object (live 1.44 LD-1)", async () => {
    getDhcpChecks.mockResolvedValue(answer([finding("dhcp.isc_and_other", "error", false, { count: 1, items: [{ service: "isc", with: "kea" }] })]));
    render(<DhcpChecksCard hostId="h1" onJump={vi.fn()} />);
    const row = await screen.findByTestId("dhcp-check-isc_and_other");
    expect(row).toHaveTextContent("network.dhcp.checks.bothItem");
    expect(row).toHaveTextContent("network.dhcp.checks.isc_and_other.title");
    expect(within(row).queryByRole("button", { name: /network.dhcp.checks.show/ })).toBeNull();
  });

  it("an ISC assignment of a caller without hosts.leases is shown by interface only", async () => {
    getDhcpChecks.mockResolvedValue(answer([finding("dhcp.duplicate_ip", "error", false, { count: 1, items: [{ a: { service: "isc", kind: "isc_staticmap", interface: "lan" }, b: { service: "isc", kind: "isc_staticmap", interface: "lan" }, n: 2 }] })]));
    render(<DhcpChecksCard hostId="h1" onJump={vi.fn()} />);
    const row = await screen.findByTestId("dhcp-check-duplicate_ip");
    expect(row).toHaveTextContent("network.dhcp.checks.kind.isc_staticmap lan ↔ network.dhcp.checks.kind.isc_staticmap lan");
    expect(row.textContent).not.toMatch(/\d+\.\d+\.\d+\.\d+/);
  });
});

describe("Netzwerk › DHCP › Overview with the checks", () => {
  const network: HostNetwork = {
    host_id: "h1", host_name: "fw", interfaces: [], vlans: [], vips: [], gateways: [], routes: [], dns_hosts: [], dhcp_hosts: [], kea_subnets: [], kea_reservations: [],
    dhcp_ranges: [{ uuid: "g1", interface: "lan", start_addr: "192.0.2.10", end_addr: "192.0.2.50", subnet_mask: "", lease_time: "", domain: "", nosync: false, description: "" }],
    management_device: null, can_configure_interfaces: true, unavailable: [],
  };

  it("puts the card below the service bar, and Show leads to the sub-page of the row (the jump itself is tested in dhcpJump.test.tsx)", async () => {
    router.push.mockReset();
    render(<DhcpPage network={network} readOnly />);
    const checks = await screen.findByTestId("dhcp-checks");
    expect(checks.compareDocumentPosition(screen.getByTestId("dhcp-service-bar")) & Node.DOCUMENT_POSITION_PRECEDING).toBeTruthy();   // below the service bar, above the tables
    expect(screen.queryByTestId("dhcp-dnsmasq-ranges")).toBeNull();       // the tables are on Assignments now
    const overlap = await screen.findByTestId("dhcp-check-range_overlap");
    fireEvent.click(within(overlap).getAllByRole("button", { name: /network.dhcp.checks.show/ })[0]);
    expect(router.push).toHaveBeenCalledWith("/network/dhcp/assignments");
  });

  it("reads the checks again when the page delivers a new network", async () => {
    const view = render(<DhcpPage network={network} readOnly />);
    await screen.findByTestId("dhcp-checks-found");
    view.rerender(<DhcpPage network={{ ...network }} readOnly />);
    await waitFor(() => expect(getDhcpChecks).toHaveBeenCalledTimes(2));
  });
});
