import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { HostNetwork } from "@/lib/api";

// 1.47 (A-16): the layout of Netzwerk stays mounted while the page under it changes (Next keeps a layout when only a child segment changes). These tests mount the
// layout around the page the way Next does and change the path segment `sub`: nothing is read again, an open dialog stays, a reload reaches the cards.
let params: { tab: string; sub?: string } = { tab: "dns" };
let query = "";
const router = { replace: vi.fn(), push: vi.fn() };
vi.mock("next/navigation", () => ({ useParams: () => params, useSearchParams: () => new URLSearchParams(query), useRouter: () => router }));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
// Stable functions, like the real provider's: the layout lists errorMessage in the dependencies of its effects.
const language = {
  language: "en", locale: "en-GB", setLanguage: () => {},
  t: (key: string, p?: Record<string, string | number>) => (p ? `${key} ${Object.values(p).join("|")}` : key), ts: (s: string) => s,
  errorMessage: (_e: unknown, fallback = "common.requestFailed") => fallback,
};
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => language }));
vi.mock("@/components/NetworkObjectSection", () => ({ NetworkObjectSection: (p: { kind: string }) => <div data-testid={`obj-${p.kind}`} /> }));
// The dialog is its own component with its own tests; here only that it is there and which change it was opened for.
vi.mock("@/components/NetworkChangeModal", () => ({
  NetworkChangeModal: (p: { kind: string; action: string; hostId: string; cameFrom?: { id: string }[]; onTransfer?: (peer: { id: string; name: string }, fields: Record<string, string>) => void; onClose: () => void; onDone: () => void }) => (
    <div role="dialog" data-testid="change-modal">{p.kind}:{p.action}:{p.hostId}<span data-testid="came-from">{(p.cameFrom ?? []).map((c) => c.id).join(",")}</span>
      <button onClick={p.onClose}>close</button><button onClick={p.onDone}>done</button>
      <button onClick={() => p.onTransfer?.({ id: "h2", name: "fw-h2" }, { hostname: "a" })}>to-h2</button><button onClick={() => p.onTransfer?.({ id: "h3", name: "fw-h3" }, { hostname: "a" })}>to-h3</button></div>
  ),
}));

const listHosts = vi.fn();
const getHostNetwork = vi.fn();
const getHostDns = vi.fn();
const refreshHostDns = vi.fn();
const getDnsFleet = vi.fn();
const getDhcpOverview = vi.fn();
const getKeaHa = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: {
    listHosts: () => listHosts(),
    getHostNetwork: (id: string) => getHostNetwork(id),
    getHostDns: (id: string) => getHostDns(id),
    refreshHostDns: (id: string) => refreshHostDns(id),
    getNetworkDrift: () => Promise.resolve({ clusters: [] }),
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: ["hosts.read"], read_only: false }),
    getDnsFleet: () => getDnsFleet(),
    getDhcpOverview: (id: string) => getDhcpOverview(id),
    getKeaHa: (id: string) => getKeaHa(id),
    getDhcpChecks: () => Promise.resolve({ host_id: "h1", findings: [], backend: "kea", isc_status: "none", unavailable: [] }),
    getDhcpUsage: () => Promise.resolve({ host_id: "h1", sampler_enabled: true, threshold_percent: 90, sampled_at: null, fresh: false, pools: [], leases_active: {} }),
    getNetworkItem: () => Promise.resolve({}),
    getHost: () => Promise.resolve({ cluster_name: null }),
    getDnsRecords: () => Promise.resolve([]),
    getDnsConsistency: () => Promise.resolve({ findings: [], checked: [], unchecked: [] }),
  },
}));

import NetworkLayout from "../[tab]/layout";
import NetworkPage from "../[tab]/page";
import NetworkSubPage from "../[tab]/[sub]/page";

// Next renders the page of the default sub-page or [sub]/page.tsx below the same layout.
const Tree = () => <NetworkLayout>{params.sub ? <NetworkSubPage /> : <NetworkPage />}</NetworkLayout>;

const net = (id: string): HostNetwork => ({
  host_id: id, host_name: `fw-${id}`, interfaces: [], vlans: [], vips: [], gateways: [], routes: [],
  dns_hosts: [{ uuid: "d1", hostname: "host-a", domain: "example.test", record_type: "A", server: "192.0.2.10", enabled: true, description: "" }],
  dhcp_hosts: [], kea_subnets: [], kea_reservations: [], dhcp_ranges: [], management_device: null, can_configure_interfaces: true, unavailable: [],
} as unknown as HostNetwork);
const inventory = () => ({
  host_id: "h1", host_name: "fw-h1", fetched_at: new Date().toISOString(), source: "settings", error: null, unavailable: [], overrides: [], forwards: [],
  acls: [], blocklists: [], settings: null, dnsmasq: null,
});

beforeEach(() => {
  params = { tab: "dns" };
  query = "";
  sessionStorage.clear();
  history.replaceState(null, "", "/");
  router.replace.mockReset();
  router.push.mockReset();
  listHosts.mockReset().mockResolvedValue([{ id: "h1", name: "fw-h1" }, { id: "h2", name: "fw-h2" }]);
  getHostNetwork.mockReset().mockImplementation((id: string) => Promise.resolve(net(id)));
  getHostDns.mockReset().mockImplementation(() => Promise.resolve(inventory()));
  refreshHostDns.mockReset().mockImplementation(() => Promise.resolve(inventory()));
  getDnsFleet.mockReset().mockResolvedValue([]);
  const st = { installed: true, enabled: true, running: true, interfaces: [] };
  getDhcpOverview.mockReset().mockResolvedValue({ host_id: "h1", services: { backend: "kea", dnsmasq: { ...st, installed: false, enabled: false }, kea: st, isc: { ...st, installed: false, enabled: false }, unavailable: [] } });
  getKeaHa.mockReset().mockResolvedValue({ host_id: "h1", status: "ok", kea_ha: { enabled: false, this_server_name_effective: "", explicit_name: false, peers: [] }, findings: [] });
});

describe("layout of Netzwerk: the management note (1.47)", () => {
  it("is shown on the pages where a change can touch the management path and not on DNS and DHCP", async () => {
    const view = render(<Tree />);
    await screen.findByText("host-a");
    expect(screen.queryByText("network.managementUnknown")).toBeNull();      // DNS
    for (const tab of ["interfaces", "vlans", "vips", "gateways", "routes", "devices"]) {
      params = { tab };
      view.rerender(<Tree />);
      expect(await screen.findByText("network.managementUnknown")).toBeInTheDocument();
    }
    params = { tab: "dhcp" };
    view.rerender(<Tree />);
    await waitFor(() => expect(screen.queryByText("network.managementUnknown")).toBeNull());
  });
});

describe("layout of Netzwerk: state that survives a step between sub-pages", () => {
  it("reads the firewalls, the inventory and the DNS inventory once when the sub-page changes", async () => {
    const view = render(<Tree />);
    await screen.findByText("host-a");
    expect(listHosts).toHaveBeenCalledTimes(1);
    expect(getHostNetwork).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(getHostDns).toHaveBeenCalledTimes(1));     // the DNS read starts one render after the name shows (flaky under load without the wait)
    for (const sub of ["forwards", "access", "settings", undefined]) {
      params = { tab: "dns", sub };
      view.rerender(<Tree />);
      await act(async () => { await Promise.resolve(); });
    }
    await screen.findByText("host-a");
    expect(listHosts).toHaveBeenCalledTimes(1);
    expect(getHostNetwork).toHaveBeenCalledTimes(1);
    expect(getHostDns).toHaveBeenCalledTimes(1);
  });

  it("changes the content and the current link, and keeps the focus on the link that was clicked", async () => {
    const view = render(<Tree />);
    await screen.findByText("host-a");
    const nav = screen.getByRole("navigation", { name: "network.subpages.dns.navLabel" });
    expect(nav.querySelector("[aria-current=page]")).toHaveTextContent("network.subpages.dns.entries");
    const forwards = screen.getByRole("link", { name: "network.subpages.dns.forwards" });
    forwards.focus();
    params = { tab: "dns", sub: "forwards" };
    view.rerender(<Tree />);
    expect(await screen.findByTestId("obj-dns_forward")).toBeInTheDocument();
    expect(screen.queryByText("host-a")).toBeNull();
    expect(nav.querySelector("[aria-current=page]")).toHaveTextContent("network.subpages.dns.forwards");
    expect(screen.getByRole("link", { name: "network.subpages.dns.forwards" })).toHaveFocus();      // the same element: the header was not rebuilt
  });

  it("keeps an open change dialog open when the sub-page changes", async () => {
    const view = render(<Tree />);
    await screen.findByText("host-a");
    fireEvent.click(screen.getByRole("button", { name: /network.rowAdd/ }));
    expect(screen.getByTestId("change-modal")).toHaveTextContent("dns_host:add:h1");
    params = { tab: "dns", sub: "access" };
    view.rerender(<Tree />);
    expect(screen.getByTestId("change-modal")).toBeInTheDocument();
  });

  it("hands the dialog on with the list of the firewalls it came from (RV29: no transfer back)", async () => {
    render(<Tree />);
    await screen.findByText("host-a");
    fireEvent.click(screen.getByRole("button", { name: /network.rowAdd/ }));
    expect(screen.getByTestId("came-from")).toHaveTextContent("");
    fireEvent.click(screen.getByRole("button", { name: "to-h2" }));
    expect(screen.getByTestId("change-modal")).toHaveTextContent("dns_host:add:h2");
    expect(screen.getByTestId("came-from")).toHaveTextContent("h1");
    fireEvent.click(screen.getByRole("button", { name: "to-h3" }));
    expect(screen.getByTestId("change-modal")).toHaveTextContent("dns_host:add:h3");
    expect(screen.getByTestId("came-from")).toHaveTextContent("h1,h2");
  });

  it("reads the inventory again after a change without closing the dialog, and the DNS inventory with it", async () => {
    render(<Tree />);
    await screen.findByText("host-a");
    fireEvent.click(screen.getByRole("button", { name: /network.rowAdd/ }));
    fireEvent.click(screen.getByRole("button", { name: "done" }));
    await waitFor(() => expect(getHostNetwork).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(refreshHostDns).toHaveBeenCalledTimes(1));
    expect(screen.getByTestId("change-modal")).toBeInTheDocument();       // a reload after a change does not tear the dialog down
    expect(listHosts).toHaveBeenCalledTimes(1);
  });

  it("reads again when a card applied a change of its own (the CSV import)", async () => {
    render(<Tree />);
    await screen.findByText("host-a");
    act(() => { window.dispatchEvent(new Event("opnexus:network-changed")); });
    await waitFor(() => expect(getHostNetwork).toHaveBeenCalledTimes(2));
  });

  it("starts the other firewall's sub-page when the picker changes, and remembers it", async () => {
    params = { tab: "dns", sub: "forwards" };
    render(<Tree />);
    await screen.findByTestId("obj-dns_forward");
    fireEvent.change(screen.getByLabelText("network.host"), { target: { value: "h2" } });
    await waitFor(() => expect(getHostNetwork).toHaveBeenCalledWith("h2"));
    expect(sessionStorage.getItem("opnexus-network-host")).toBe("h2");
  });
});

describe("layout of Netzwerk: old addresses", () => {
  it("replaces ?fix= on the default page by Settings with the whole query, and opens the dialog once there", async () => {
    query = "host=h1&fix=dns_dnssec";
    const view = render(<Tree />);
    await waitFor(() => expect(router.replace).toHaveBeenCalledWith("/network/dns/settings?host=h1&fix=dns_dnssec"));
    expect(screen.queryByTestId("change-modal")).toBeNull();       // not on the page the old link named
    params = { tab: "dns", sub: "settings" };
    view.rerender(<Tree />);
    const dialog = await screen.findByTestId("change-modal");
    expect(dialog).toHaveTextContent("unbound_settings:set:h1");
    fireEvent.click(screen.getByRole("button", { name: "close" }));
    view.rerender(<Tree />);
    await act(async () => { await Promise.resolve(); });
    expect(screen.queryByTestId("change-modal")).toBeNull();       // once per finding and firewall
  });

  it("opens the dialog right away when the link already names Settings", async () => {
    params = { tab: "dns", sub: "settings" };
    query = "host=h1&fix=dns_identity";
    render(<Tree />);
    expect(await screen.findByTestId("change-modal")).toHaveTextContent("unbound_settings:set:h1");
    expect(router.replace).not.toHaveBeenCalled();
  });

  it("sends an unknown sub-page to its page, with the query", async () => {
    params = { tab: "dns", sub: "nonsense" };
    query = "host=h1";
    render(<Tree />);
    await waitFor(() => expect(router.replace).toHaveBeenCalledWith("/network/dns?host=h1"));
    params = { tab: "vlans", sub: "nonsense" };
    render(<Tree />);
    await waitFor(() => expect(router.replace).toHaveBeenCalledWith("/network/vlans?host=h1"));
  });

  it("sends an old anchor to the page of its card, keeping the hash", async () => {
    history.replaceState(null, "", "/network/dns#dns-forwards");
    render(<Tree />);
    await waitFor(() => expect(router.replace).toHaveBeenCalledWith("/network/dns/forwards#dns-forwards"));
  });

  it("scrolls to the card of the anchor once it is on screen", async () => {
    const scroll = vi.fn();
    Element.prototype.scrollIntoView = scroll;
    history.replaceState(null, "", "/network/dns/forwards#dns-dot");
    params = { tab: "dns", sub: "forwards" };
    render(<Tree />);
    await waitFor(() => expect(scroll).toHaveBeenCalled());
    expect(router.replace).not.toHaveBeenCalled();
  });

  it("does nothing for an address that is right", async () => {
    query = "host=h1&q=host-a.example.test";
    render(<Tree />);
    await screen.findByText("host-a");
    expect(router.replace).not.toHaveBeenCalled();
  });
});

describe("layout of Netzwerk: All firewalls", () => {
  it("is a page without a firewall: no picker, no inventory, and 'Open' chooses the firewall and goes to the entries", async () => {
    params = { tab: "dns", sub: "fleet" };
    getDnsFleet.mockResolvedValue([{
      host_id: "h2", host_name: "fw-h2", cluster_name: null, fetched_at: null, unbound_enabled: null, acl_default_action: null, error: null,
      counts: { overrides: 0, aliases: 0, forwards: 0, dot: 0, acls: 0, blocklists: 0 },
    }]);
    render(<Tree />);
    await screen.findByText("fw-h2");
    expect(screen.queryByLabelText("network.host")).toBeNull();
    expect(getHostNetwork).not.toHaveBeenCalled();
    expect(getHostDns).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "network.dns.fleet.open" }));
    expect(router.push).toHaveBeenCalledWith("/network/dns");
    expect(sessionStorage.getItem("opnexus-network-host")).toBe("h2");
  });
});

describe("layout of Netzwerk: pages without sub-pages", () => {
  it("shows no row of sub-pages and the table of the page", async () => {
    params = { tab: "vlans" };
    render(<Tree />);
    expect(await screen.findByText("network.empty")).toBeInTheDocument();
    expect(screen.queryByRole("navigation", { name: "network.subpages.dns.navLabel" })).toBeNull();
    expect(router.replace).not.toHaveBeenCalled();
  });
});

describe("layout of Netzwerk: DHCP (1.47, A-16 part 2)", () => {
  it("reads the firewalls, the inventory and the DHCP overview once when the sub-page changes, and shows the service bar on every sub-page", async () => {
    params = { tab: "dhcp" };
    const view = render(<Tree />);
    await screen.findByTestId("dhcp-checks");
    expect(screen.getByRole("navigation", { name: "network.subpages.dhcp.navLabel" })).toBeInTheDocument();
    expect(listHosts).toHaveBeenCalledTimes(1);
    expect(getHostNetwork).toHaveBeenCalledTimes(1);
    expect(getDhcpOverview).toHaveBeenCalledTimes(1);
    for (const sub of ["assignments", "service", "ha", undefined]) {
      params = { tab: "dhcp", sub };
      view.rerender(<Tree />);
      await act(async () => { await Promise.resolve(); });
      expect(screen.getByTestId("dhcp-service-bar")).toBeInTheDocument();
    }
    await screen.findByTestId("dhcp-checks");
    expect(listHosts).toHaveBeenCalledTimes(1);
    expect(getHostNetwork).toHaveBeenCalledTimes(1);
    expect(getDhcpOverview).toHaveBeenCalledTimes(1);
  });

  it("changes the content and the current link, keeps the focus on the link that was clicked, and keeps an open change dialog", async () => {
    params = { tab: "dhcp" };
    const view = render(<Tree />);
    await screen.findByTestId("dhcp-checks");
    const nav = screen.getByRole("navigation", { name: "network.subpages.dhcp.navLabel" });
    expect(nav.querySelector("[aria-current=page]")).toHaveTextContent("network.subpages.dhcp.overview");
    const link = screen.getByRole("link", { name: "network.subpages.dhcp.assignments" });
    link.focus();
    params = { tab: "dhcp", sub: "assignments" };
    view.rerender(<Tree />);
    fireEvent.click((await screen.findAllByRole("button", { name: /network.rowAdd/ }))[0]);
    expect(screen.getByTestId("change-modal")).toHaveTextContent("dhcp_host:add:h1");
    params = { tab: "dhcp", sub: "service" };
    view.rerender(<Tree />);
    expect(screen.getByTestId("change-modal")).toBeInTheDocument();
    expect(nav.querySelector("[aria-current=page]")).toHaveTextContent("network.subpages.dhcp.service");
    expect(screen.getByRole("link", { name: "network.subpages.dhcp.assignments" })).toBe(link);      // the same element: the header was not rebuilt
  });

  it("shows High availability with the card and the peers on a firewall with Kea, and only the explanation without it (no request for the card)", async () => {
    params = { tab: "dhcp", sub: "ha" };
    const view = render(<Tree />);
    expect(await screen.findByTestId("dhcp-kea-ha")).toBeInTheDocument();
    expect(screen.getByTestId("obj-kea_peer")).toBeInTheDocument();
    view.unmount();
    getKeaHa.mockClear();
    const st = { installed: false, enabled: false, running: false, interfaces: [] };
    getDhcpOverview.mockResolvedValue({ host_id: "h1", services: { backend: "none", dnsmasq: { ...st, installed: true }, kea: st, isc: st, unavailable: [] } });
    render(<Tree />);
    expect(await screen.findByText("network.dhcp.keaHa.noKea")).toBeInTheDocument();
    await new Promise((resolve) => setTimeout(resolve, 50));                  // a late request of the tree above would show up here
    expect(getKeaHa).not.toHaveBeenCalled();
  });

  it("sends an unknown DHCP sub-page to the overview, and leaves the old Overview address (also with ?host=) alone", async () => {
    params = { tab: "dhcp", sub: "nonsense" };
    query = "host=h1";
    render(<Tree />);
    await waitFor(() => expect(router.replace).toHaveBeenCalledWith("/network/dhcp?host=h1"));
    router.replace.mockReset();
    params = { tab: "dhcp" };
    render(<Tree />);
    await screen.findAllByTestId("dhcp-checks");
    expect(router.replace).not.toHaveBeenCalled();
  });
});
