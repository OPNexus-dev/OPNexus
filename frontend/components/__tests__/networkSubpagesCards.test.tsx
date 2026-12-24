import { render, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import type { HostNetwork } from "@/lib/api";
import type { HostDns } from "@/lib/dns";

// 1.47 (A-16): every card of Netzwerk › DNS stands on exactly ONE sub-page, and no sub-page has more than six cards ("do not overload the pages").
// The list of the cards is ANCHOR_SUBPAGE of lib/networkSubpages.ts (id of the card -> its sub-page); a card that is on screen but not in that list fails here.
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: {
    getHostDns: () => Promise.resolve(inventory()),
    refreshHostDns: () => Promise.resolve(inventory()),
    getNetworkDrift: () => Promise.resolve({ clusters: [] }),
    getDnsStats: () => Promise.resolve({ host_id: "h1", available: false, reason: "not_running", queries: null, cache_hits: null, cache_misses: null, hit_ratio: null }),
    listHosts: () => Promise.resolve([]),
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: ["hosts.read"], read_only: true }),
    getDnsUsage: () => Promise.resolve({ host_id: "h1", sampler_enabled: true, sampled_at: "2026-12-18T10:00:00Z", fresh: true, queries_total: 10, cache_hits_total: 5, hit_ratio: 0.5, points: [] }),
    getDnsUpstreams: () => Promise.resolve({ host_id: "h1", status: "none", rows: [] }),
    getDnsFleet: () => Promise.resolve([]),
    getDnsRecords: () => Promise.resolve([]),
    getDnsConsistency: () => Promise.resolve({ findings: [], checked: [], unchecked: [] }),
  },
}));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
vi.mock("next/navigation", () => ({ useSearchParams: () => new URLSearchParams("") }));
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({
    language: "en", locale: "en-GB", setLanguage: () => {},
    t: (key: string) => key, ts: (s: string) => s,
    errorMessage: (_e: unknown, fallback = "common.requestFailed") => fallback,
  }),
}));
vi.mock("@/components/NetworkObjectSection", () => ({ NetworkObjectSection: (p: { kind: string }) => <div data-testid={`obj-${p.kind}`} /> }));

import { DnsFleet } from "@/components/network/DnsFleet";
import { DnsFrame } from "@/components/network/DnsFrame";
import { DnsPanel } from "@/components/network/DnsPanel";
import { ANCHOR_SUBPAGE, SUBPAGES } from "@/lib/networkSubpages";

const network = {
  host_id: "h1", host_name: "fw", interfaces: [], vlans: [], vips: [], gateways: [], routes: [],
  dns_hosts: [{ uuid: "d1", hostname: "host-a", domain: "example.test", record_type: "A", server: "192.0.2.10", enabled: true, description: "" }],
  dhcp_hosts: [], kea_subnets: [], kea_reservations: [], dhcp_ranges: [], management_device: null, can_configure_interfaces: true, unavailable: [],
} as unknown as HostNetwork;
function inventory(): HostDns {
  return {
    host_id: "h1", host_name: "fw", fetched_at: new Date().toISOString(), source: "settings", error: null, unavailable: [], overrides: [], forwards: [],
    acls: [{ uuid: "c1", enabled: true, name: "lan", action: "allow", networks: ["192.0.2.0/24"], description: "" }],
    blocklists: [{ uuid: "b1", enabled: true, description: "ads", types: [], custom_lists: 0, allowlist_count: 0, blocklist_count: 0, wildcard_count: 0, source_nets: [] }],
    settings: {
      enabled: true, port: 53, active_interfaces: [], dnssec: true, dns64: false, regdhcp: true, regdhcpstatic: false, regdhcpdomain: "", hideidentity: true, hideversion: true,
      prefetch: false, rebind_protection: true, privateaddress_count: 1, acl_default_action: "deny", forwarding_system_nameservers: false, query_logging: false,
    },
    dnsmasq: { enabled: false, port: 5353, regdhcp: false, regdhcpstatic: false },
  };
}

// The card names of a page: every anchor of the table that is on screen as an id or as a test id (a few cards carry both).
const cardsOn = (root: HTMLElement) => Object.keys(ANCHOR_SUBPAGE).filter((name) => root.querySelector(`[id="${name}"], [data-testid="${name}"]`));
const expected = (slug: string) => Object.entries(ANCHOR_SUBPAGE).filter(([, s]) => s === slug).map(([id]) => id).sort();

beforeEach(() => setViewport(1440));

describe("every card of Network › DNS stands on exactly one sub-page", () => {
  const pages = SUBPAGES.dns.map((p) => p.slug);

  it.each(pages)("sub-page '%s' shows its cards and no others", async (slug) => {
    const { container } = slug === "fleet"
      ? render(<DnsFleet onOpenHost={() => {}} />)
      : render(<DnsFrame network={network} onChange={() => {}} readOnly={false} reloadKey={0}><DnsPanel sub={slug || undefined} /></DnsFrame>);
    await waitFor(() => expect(cardsOn(container).sort()).toEqual(expected(slug)));
    // no card of this family on the page is missing from the list (a new card must be placed on purpose); cards are the rounded frames with an id
    const claimed = Array.from(container.querySelectorAll("[id^='dns-'].rounded-2xl")).map((el) => el.id);
    for (const id of claimed) expect(Object.keys(ANCHOR_SUBPAGE), `${id} on '${slug}'`).toContain(id);
    expect(cardsOn(container).length, `cards on '${slug}'`).toBeLessThanOrEqual(6);
    expect(cardsOn(container).length).toBeGreaterThanOrEqual(2);      // a sub-page with a single card does not exist
  });

  it("covers all 19 cards of the page, each on one page (the table is a partition)", () => {
    const all = pages.flatMap((slug) => expected(slug));
    expect(all).toHaveLength(Object.keys(ANCHOR_SUBPAGE).length);
    expect(new Set(all).size).toBe(all.length);
    expect(all).toHaveLength(19);
  });
});
