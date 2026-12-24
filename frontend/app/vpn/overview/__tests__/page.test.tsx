import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// 1.47 A-9: the VPN overview shows the tunnels OPNexus already knows (no new endpoint, no live state): a diagram and a table with the same data.
const m = vi.hoisted(() => ({ listIpsecTunnels: vi.fn(), listOpenVpnInstances: vi.fn(), listWireguardTunnels: vi.fn(), listHosts: vi.fn(), listGroups: vi.fn(), getOverlay: vi.fn() }));
const held = vi.hoisted(() => ({ permissions: new Set<string>() }));
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  locale: "en-GB",
  language: "en",
  errorMessage: (e: unknown, key?: string) => `err:${key ?? (e as Error).message}`,
}));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/lib/mayRead", () => ({ mayRead: (p: string) => Promise.resolve(held.permissions.has(p)) }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => true, useHolds: () => true, usePermissions: () => ({ loaded: true, permissions: new Set<string>(), readOnly: false }) }));
vi.mock("@/lib/useBreakpoint", () => ({ useBreakpoint: () => "desktop" }));

import { setViewport } from "@/test/viewport";
import VpnOverviewPage from "../page";

const counts = { targets: 1, active_targets: 1, changes: 0, errors: 0, retained: 0 };
const ipsec = (id: string, host: string, remote: string) => ({
  id, description: `site-${id}`, local_address: "192.0.2.1", remote_address: remote, ike_version: "ikev2", proposal: "default", local_identity: "a", remote_identity: "b",
  local_networks: "192.0.2.0/24", remote_networks: "198.51.100.0/24", esp_proposal: "default", enabled: true, target_host_ids: [host], target_group_ids: [], pre_shared_key_set: true,
  created_at: "", updated_at: "", effective_host_ids: [host], workflow_state: "synced", workflow_counts: counts, deployments: [],
});
const hostList = (n: number) => Array.from({ length: n }, (_, i) => ({ id: `h${String(i).padStart(2, "0")}`, name: `fw-${String(i).padStart(2, "0")}` }));

beforeEach(() => {
  setViewport(1440);
  Object.values(m).forEach((fn) => fn.mockReset());
  held.permissions = new Set(["hosts.read", "policy.read", "settings.read"]);
  m.listIpsecTunnels.mockResolvedValue([]);
  m.listOpenVpnInstances.mockResolvedValue([]);
  m.listWireguardTunnels.mockResolvedValue([]);
  m.listHosts.mockResolvedValue(hostList(3));
  m.listGroups.mockResolvedValue([]);
  m.getOverlay.mockResolvedValue({ settings: { enabled: true }, peers: [] });
});

describe("VPN overview page", () => {
  it("shows the empty state when there is no tunnel", async () => {
    render(<VpnOverviewPage />);
    expect(await screen.findByText("vpnOverview.empty")).toBeInTheDocument();
    expect(screen.queryByTestId("vpn-graph")).toBeNull();
  });

  it("draws the diagram with title and description; firewalls and lines are links to their existing pages", async () => {
    m.listIpsecTunnels.mockResolvedValue([ipsec("t1", "h00", "198.51.100.7"), ipsec("t2", "h01", "198.51.100.8")]);
    m.getOverlay.mockResolvedValue({ settings: { enabled: true }, peers: [{ id: "p1", name: "branch", ip: "10.99.0.2", public_key: "k", host_id: "h02", host_name: "fw-02", connected: false, last_handshake_at: null, rx_bytes: 0, tx_bytes: 0, remote_endpoint: null }] });
    render(<VpnOverviewPage />);
    const svg = await screen.findByTestId("vpn-graph");
    expect(svg.querySelector("title")?.textContent).toBe("vpnOverview.diagramTitle");
    expect(svg.querySelector("desc")?.textContent).toContain('"firewalls":3');
    expect(svg.getAttribute("aria-labelledby")).toBe(svg.querySelector("title")?.id);
    expect(svg.getAttribute("aria-describedby")).toBe(svg.querySelector("desc")?.id);
    const hrefs = within(svg).getAllByRole("link").map((a) => a.getAttribute("href")).sort();
    expect(hrefs).toEqual(["/hosts/h00", "/hosts/h01", "/hosts/h02", "/ipsec?tunnel=t1", "/ipsec?tunnel=t2", "/overlay", "/overlay"]);
    // keyboard: every link is a normal focusable anchor, the scroll region is focusable too
    expect(screen.getByRole("region", { name: "vpnOverview.scrollRegion" })).toHaveAttribute("tabindex", "0");
    expect(within(svg).getAllByTestId("vpn-edge")[0]).not.toHaveAttribute("tabindex", "-1");
    expect(screen.getByRole("list", { name: "vpnOverview.legend" })).toBeInTheDocument();
  });

  it("the table holds the same tunnels, also those without a firewall, with links", async () => {
    m.listIpsecTunnels.mockResolvedValue([ipsec("t1", "h00", "198.51.100.7"), { ...ipsec("t2", "h00", "198.51.100.8"), effective_host_ids: [] }]);
    render(<VpnOverviewPage />);
    await screen.findByTestId("vpn-graph");
    expect(screen.getByText('vpnOverview.unassigned {"count":1}')).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText("vpnOverview.viewTable"));
    const table = await screen.findByRole("table", { name: "vpnOverview.tableCaption" });
    expect(within(table).getByRole("link", { name: "site-t1" })).toHaveAttribute("href", "/ipsec?tunnel=t1");
    expect(within(table).getByRole("link", { name: "site-t2" })).toHaveAttribute("href", "/ipsec?tunnel=t2");
    expect(within(table).getByRole("link", { name: "fw-00" })).toHaveAttribute("href", "/hosts/h00");
    expect(within(table).getByText("vpnOverview.notAssigned")).toBeInTheDocument();
    expect(screen.queryByTestId("vpn-graph")).toBeNull();
  });

  it("asks only for what the account may read: no host, group or overlay request without the rights (no 403 in the console)", async () => {
    held.permissions = new Set();
    m.listIpsecTunnels.mockResolvedValue([ipsec("t1", "11111111-aaaa", "198.51.100.7")]);
    render(<VpnOverviewPage />);
    await screen.findByTestId("vpn-graph");
    expect(m.listHosts).not.toHaveBeenCalled();
    expect(m.listGroups).not.toHaveBeenCalled();
    expect(m.getOverlay).not.toHaveBeenCalled();
    expect(screen.getByText("11111111")).toBeInTheDocument();   // no host list: the id stands in for the name
  });

  it("a failing optional request does not break the page", async () => {
    m.listIpsecTunnels.mockResolvedValue([ipsec("t1", "h00", "198.51.100.7")]);
    m.getOverlay.mockRejectedValue(new Error("boom"));
    render(<VpnOverviewPage />);
    expect(await screen.findByTestId("vpn-graph")).toBeInTheDocument();
  });

  it("a failing tunnel list shows the error with a retry", async () => {
    m.listIpsecTunnels.mockRejectedValueOnce(new Error("x"));
    render(<VpnOverviewPage />);
    expect(await screen.findByRole("alert")).toHaveTextContent("err:vpnOverview.loadFailed");
    m.listIpsecTunnels.mockResolvedValue([ipsec("t1", "h00", "198.51.100.7")]);
    fireEvent.click(screen.getByRole("button", { name: "vpnOverview.retry" }));
    expect(await screen.findByTestId("vpn-graph")).toBeInTheDocument();
  });
});

describe("VPN overview page, large fleet", () => {
  function fleet(n: number) {
    const hs = hostList(n);
    m.listHosts.mockResolvedValue(hs);
    m.listGroups.mockResolvedValue(Array.from({ length: 5 }, (_, g) => ({ id: `g${g}`, name: `Region ${g}`, description: "", host_ids: hs.filter((_, i) => i % 5 === g).map((h) => h.id) })));
    m.listIpsecTunnels.mockResolvedValue(hs.map((h, i) => ipsec(`t${i}`, h.id, `198.51.100.${(i % 250) + 1}`)));
  }

  it("starts folded with one bar per group; a bar opens and closes with the keyboard and tells its state", async () => {
    fleet(60);
    render(<VpnOverviewPage />);
    const svg = await screen.findByTestId("vpn-graph");
    const bars = within(svg).getAllByTestId("vpn-bar");
    expect(bars.length).toBeGreaterThanOrEqual(5);
    expect(bars.every((b) => b.getAttribute("aria-expanded") === "false")).toBe(true);
    expect(within(svg).queryAllByTestId("vpn-node")).toHaveLength(0);
    expect(screen.getByText("vpnOverview.foldedHint")).toBeInTheDocument();
    const first = bars[0];
    expect(first.getAttribute("aria-label")).toContain('"nodes":12');
    fireEvent.keyDown(first, { key: "Enter" });
    await waitFor(() => expect(within(svg).getAllByTestId("vpn-bar")[0]).toHaveAttribute("aria-expanded", "true"));
    expect(within(svg).getAllByTestId("vpn-node").filter((n) => n.getAttribute("data-role") === "firewall")).toHaveLength(12);
    fireEvent.keyDown(within(svg).getAllByTestId("vpn-bar")[0], { key: " " });
    await waitFor(() => expect(within(svg).queryAllByTestId("vpn-node")).toHaveLength(0));
  });

  it("'Unfold all' shows every firewall (a scrollable picture, nothing hidden), 'Fold all' goes back", async () => {
    fleet(60);
    render(<VpnOverviewPage />);
    const svg = await screen.findByTestId("vpn-graph");
    fireEvent.click(screen.getByRole("button", { name: "vpnOverview.expandAll" }));
    await waitFor(() => expect(within(svg).getAllByTestId("vpn-node").filter((n) => n.getAttribute("data-role") === "firewall")).toHaveLength(60));
    expect(within(svg).getAllByTestId("vpn-edge")).toHaveLength(60);
    expect(screen.getByText("vpnOverview.labelsHint")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "vpnOverview.collapseAll" }));
    await waitFor(() => expect(within(svg).queryAllByTestId("vpn-node")).toHaveLength(0));
  });
});
