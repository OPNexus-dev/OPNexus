import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { useEffect, useState } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import { DhcpPage } from "@/test/dhcp";
import type { HostNetwork } from "@/lib/api";
import type { DhcpChecks, DhcpFinding } from "@/lib/dhcp";
import { forgetPermissions } from "@/lib/usePermissions";

// 1.47 (A-16): "Show" of a check on Netzwerk › DHCP › Overview leads to a row on ANOTHER sub-page. The frame remembers the wish, the address changes (a step in the
// history, so the browser's Back leads to the overview again), and once the page holds the row it is scrolled to, marked for four seconds and focused. A list that
// loads later is waited for at most five seconds; a row that never comes is given up without a message.
const router = { push: vi.fn(), replace: vi.fn() };
vi.mock("next/navigation", () => ({ useRouter: () => router }));

const getDhcpChecks = vi.fn();
const getDhcpOverview = vi.fn();
// The option list of Kea arrives late (it is a list of its own that reads the firewall): the row appears `optionDelay` milliseconds after the card is mounted.
let optionDelay = 0;
vi.mock("@/components/NetworkObjectSection", () => ({
  NetworkObjectSection: ({ kind }: { kind: string }) => <LateRows kind={kind} />,
}));
function LateRows({ kind }: { kind: string }) {
  const [shown, setShown] = useState(kind !== "kea_option" || optionDelay === 0);
  useEffect(() => {
    if (shown) return;
    const timer = setTimeout(() => setShown(true), optionDelay);
    return () => clearTimeout(timer);
  }, [shown]);
  return <div data-testid={`obj-${kind}`}>{shown && kind === "kea_option" && <ul><li data-row-id="o1">option</li></ul>}</div>;
}
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: {
    me: () => Promise.resolve({ authenticated: true, role: "read_only", permissions: ["hosts.read"] }),
    getDhcpChecks: (...a: unknown[]) => getDhcpChecks(...a),
    getDhcpOverview: (...a: unknown[]) => getDhcpOverview(...a),
    getDhcpUsage: () => Promise.resolve({ host_id: "h1", sampler_enabled: true, threshold_percent: 90, sampled_at: null, fresh: false, pools: [], leases_active: {} }),
    getKeaHa: () => Promise.resolve({ host_id: "h1", status: "ok", kea_ha: { enabled: false, this_server_name_effective: "", explicit_name: false, peers: [] }, findings: [] }),
    getHost: () => Promise.resolve({ cluster_name: null }),
    getNetworkItem: () => Promise.resolve({}),
  },
}));

const finding = (id: string, severity: DhcpFinding["severity"], params: DhcpFinding["params"]): DhcpFinding => ({ id, severity, passed: false, params });
const answer = (findings: DhcpFinding[]): DhcpChecks => ({ host_id: "h1", findings, backend: "kea", isc_status: "ok", unavailable: [] });
const OVERLAP = finding("dhcp.range_overlap", "error", { count: 1, items: [{ a: { service: "dnsmasq", kind: "dhcp_range", uuid: "g1", text: "192.0.2.10 - 192.0.2.50" }, b: { service: "kea", kind: "kea_subnet", uuid: "s1", text: "192.0.2.40 - 192.0.2.90" }, n: 2 }] });
const OPTION = finding("dhcp.option_unused", "info", { count: 1, items: [{ service: "kea", kind: "kea_option", uuid: "o1", text: "routers" }] });
const ISC = finding("dhcp.reservation_in_pool", "info", { count: 1, items: [{ service: "isc", kind: "isc_staticmap", interface: "lan", address: "192.0.2.150" }] });

const state = { installed: true, enabled: true, running: true, interfaces: [] };
const network: HostNetwork = {
  host_id: "h1", host_name: "fw", interfaces: [], vlans: [], vips: [], gateways: [], routes: [], dns_hosts: [], dhcp_hosts: [], kea_reservations: [],
  kea_subnets: [{ uuid: "s1", subnet: "192.0.2.0/24", pools: "", routers: "", dns_servers: "", description: "" }],
  dhcp_ranges: [{ uuid: "g1", interface: "lan", start_addr: "192.0.2.10", end_addr: "192.0.2.50", subnet_mask: "", lease_time: "", domain: "", nosync: false, description: "" }],
  management_device: null, can_configure_interfaces: true, unavailable: [],
};

const scroll = vi.fn();
function Tree({ sub }: { sub?: string }) { return <DhcpPage network={network} readOnly sub={sub} />; }

beforeEach(() => {
  forgetPermissions();
  setViewport(1440);
  router.push.mockReset();
  router.replace.mockReset();
  scroll.mockReset();
  Element.prototype.scrollIntoView = scroll;
  optionDelay = 0;
  getDhcpChecks.mockReset().mockResolvedValue(answer([OVERLAP, OPTION, ISC]));
  getDhcpOverview.mockReset().mockResolvedValue({
    host_id: "h1", services: { backend: "kea", dnsmasq: state, kea: state, isc: state, unavailable: [] }, isc: { staticmaps_hidden: false, interfaces: [] }, isc_status: "ok",
  });
});
afterEach(() => { vi.useRealTimers(); });

const show = async (check: string, index = 0) => {
  const row = await screen.findByTestId(check);
  fireEvent.click(within(row).getAllByRole("button", { name: /network.dhcp.checks.show/ })[index]);
};

describe("Show of a check across the sub-pages of DHCP", () => {
  it("pushes the address of Assignments (a step in the history), and marks, scrolls to and focuses the row once that page is there", async () => {
    const view = render(<Tree />);
    await show("dhcp-check-range_overlap");
    expect(router.push).toHaveBeenCalledTimes(1);
    expect(router.push).toHaveBeenCalledWith("/network/dhcp/assignments");
    expect(router.replace).not.toHaveBeenCalled();                          // Back leads to the overview again
    expect(screen.queryByTestId("dhcp-dnsmasq-ranges")).toBeNull();         // still the overview: the address is changed by the router, which the test plays
    view.rerender(<Tree sub="assignments" />);
    const row = (await waitFor(() => {
      const el = document.querySelector<HTMLElement>('[data-row-id="g1"]');
      expect(el).not.toBeNull();
      return el!;
    }));
    await waitFor(() => expect(scroll).toHaveBeenCalledTimes(1));
    expect(scroll).toHaveBeenCalledWith(expect.objectContaining({ block: "center" }));
    expect(row.className).toContain("tone-warning-bg");
    expect(row).toHaveFocus();
    expect(row).toHaveAttribute("tabindex", "-1");                          // focusable by the program only, not part of the tab order
  });

  it("takes the second object of a pair, on its own sub-page (the Kea subnet is on Assignments too)", async () => {
    const view = render(<Tree />);
    await show("dhcp-check-range_overlap", 1);
    view.rerender(<Tree sub="assignments" />);
    await waitFor(() => expect(document.querySelector('[data-row-id="s1"]')).toHaveFocus());
  });

  it("removes the mark after four seconds", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const view = render(<Tree />);
    await show("dhcp-check-range_overlap");
    view.rerender(<Tree sub="assignments" />);
    await waitFor(() => expect(document.querySelector('[data-row-id="g1"]')?.className).toContain("tone-warning-bg"));
    act(() => { vi.advanceTimersByTime(4100); });
    expect(document.querySelector('[data-row-id="g1"]')?.className).not.toContain("tone-warning-bg");
  });

  it("goes to Service for a Kea option and waits for the list that loads later", async () => {
    optionDelay = 300;
    const view = render(<Tree />);
    await show("dhcp-check-option_unused");
    expect(router.push).toHaveBeenCalledWith("/network/dhcp/service");
    view.rerender(<Tree sub="service" />);
    expect(document.querySelector('[data-row-id="o1"]')).toBeNull();        // not there yet
    expect(scroll).not.toHaveBeenCalled();
    await waitFor(() => expect(document.querySelector('[data-row-id="o1"]')).toHaveFocus(), { timeout: 2000 });
    expect(scroll).toHaveBeenCalledTimes(1);
  });

  it("goes to the ISC section (it has no row of its own) and focuses it", async () => {
    const view = render(<Tree />);
    await show("dhcp-check-reservation_in_pool");
    expect(router.push).toHaveBeenCalledWith("/network/dhcp/assignments");
    view.rerender(<Tree sub="assignments" />);
    await waitFor(() => expect(screen.getByTestId("dhcp-isc")).toHaveFocus());
    expect(scroll).toHaveBeenCalledTimes(1);
  });

  it("gives up after five seconds without a message when the row never comes, and does not jump later", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    optionDelay = 6000;
    const view = render(<Tree />);
    await show("dhcp-check-option_unused");
    view.rerender(<Tree sub="service" />);
    act(() => { vi.advanceTimersByTime(5100); });
    act(() => { vi.advanceTimersByTime(1500); });                           // the row is there now, but the search is over
    expect(document.querySelector('[data-row-id="o1"]')).not.toBeNull();
    expect(scroll).not.toHaveBeenCalled();
    expect(document.querySelector('[data-row-id="o1"]')).not.toHaveFocus();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("does not jump when the person goes somewhere else instead of to the page of the row", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const view = render(<Tree />);
    await show("dhcp-check-range_overlap");
    view.rerender(<Tree sub="ha" />);                                       // another sub-page than the one the row is on
    act(() => { vi.advanceTimersByTime(5100); });
    view.rerender(<Tree sub="assignments" />);                              // coming back later: the wish has expired
    expect(document.querySelector('[data-row-id="g1"]')).not.toHaveFocus();
    expect(scroll).not.toHaveBeenCalled();
  });
});
