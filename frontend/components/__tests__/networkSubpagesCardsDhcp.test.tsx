import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import { DhcpPage } from "@/test/dhcp";
import type { HostNetwork } from "@/lib/api";
import { forgetPermissions } from "@/lib/usePermissions";
import { DHCP_CARD_SUBPAGE, SUBPAGES } from "@/lib/networkSubpages";

// 1.47 (A-16 part 2): every card of Netzwerk › DHCP stands on exactly ONE sub-page, and no sub-page has more than six cards ("do not overload the pages").
// The list is DHCP_CARD_SUBPAGE of lib/networkSubpages.ts (data-testid of the card -> its sub-page). A card that is on a page but not in the list fails here,
// so a new card is placed on purpose. The pages are rendered with everything installed (dnsmasq, Kea, ISC) and an account that may read the leases: the fullest case.
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: () => {}, replace: () => {} }) }));
vi.mock("@/components/NetworkObjectSection", () => ({ NetworkObjectSection: (p: { kind: string }) => <div data-testid={`obj-${p.kind}`} /> }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

const state = { installed: true, enabled: true, running: true, interfaces: [] };
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: ["hosts.read", "hosts.leases"], read_only: false }),
    getDhcpOverview: () => Promise.resolve({
      host_id: "h1", services: { backend: "kea", dnsmasq: state, kea: state, isc: state, unavailable: [] }, isc: { staticmaps_hidden: false, interfaces: [] }, isc_status: "ok",
    }),
    getDhcpChecks: () => Promise.resolve({ host_id: "h1", findings: [], backend: "kea", isc_status: "ok", unavailable: [] }),
    getDhcpUsage: () => Promise.resolve({ host_id: "h1", sampler_enabled: true, threshold_percent: 90, sampled_at: null, fresh: false, pools: [], leases_active: {} }),
    getDhcpLeases: () => Promise.resolve({ rows: [], stats: { total: 0, shown: 0, truncated: 0, skipped: 0, inactive: 0 }, unavailable: [] }),
    getKeaHa: () => Promise.resolve({ host_id: "h1", status: "ok", kea_ha: { enabled: false, this_server_name_effective: "", explicit_name: false, peers: [] }, findings: [] }),
    getDhcpMore: () => Promise.resolve({}),
    getNetworkItem: () => Promise.resolve({}),
    getHost: () => Promise.resolve({ cluster_name: null }),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
  },
}));

const network = {
  host_id: "h1", host_name: "fw", interfaces: [], vlans: [], vips: [], gateways: [], routes: [], dns_hosts: [],
  dhcp_hosts: [], kea_subnets: [], kea_reservations: [], dhcp_ranges: [], management_device: null, can_configure_interfaces: true, unavailable: [],
} as unknown as HostNetwork;

const cards = Object.keys(DHCP_CARD_SUBPAGE);
const on = (page: HTMLElement) => cards.filter((id) => page.querySelector(`[data-testid="${id}"]`));
const expected = (slug: string) => Object.entries(DHCP_CARD_SUBPAGE).filter(([, s]) => s === slug).map(([id]) => id).sort();

beforeEach(() => {
  forgetPermissions();
  setViewport(1440);
});

describe("every card of Network › DHCP stands on exactly one sub-page", () => {
  const pages = SUBPAGES.dhcp.map((p) => p.slug);

  it.each(pages)("sub-page '%s' shows its cards and no others", async (slug) => {
    render(<DhcpPage network={network} sub={slug || undefined} />);
    const page = await screen.findByTestId(`dhcp-page-${slug || "overview"}`);
    await waitFor(() => expect(on(page).sort()).toEqual(expected(slug)));
    // nothing on the page is a card that the list does not know: every direct child of the page is a listed card
    for (const child of Array.from(page.children)) {
      expect(cards, `${child.tagName} ${child.getAttribute("data-testid")} on '${slug}'`).toContain(child.getAttribute("data-testid"));
    }
    expect(on(page).length, `cards on '${slug}'`).toBeLessThanOrEqual(6);
    expect(on(page).length).toBeGreaterThanOrEqual(2);      // a sub-page with a single card does not exist
  });

  it("covers all 18 cards of the page, each on one page (the table is a partition)", () => {
    const all = pages.flatMap((slug) => expected(slug));
    expect(all).toHaveLength(cards.length);
    expect(new Set(all).size).toBe(all.length);
    expect(all).toHaveLength(18);
    for (const slug of Object.values(DHCP_CARD_SUBPAGE)) expect(pages).toContain(slug);
  });

  it("gives the page of the migration report no slug of the list (it is a page of its own)", () => {
    expect(pages).not.toContain("migration");
  });
});
