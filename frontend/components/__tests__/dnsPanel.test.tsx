import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import type { HostNetwork } from "@/lib/api";
import type { HostDns } from "@/lib/dns";

const getHostDns = vi.fn();
const refreshHostDns = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: {
    getHostDns: (...a: unknown[]) => getHostDns(...a),
    refreshHostDns: (...a: unknown[]) => refreshHostDns(...a),
    // the diagnostics card (WP-17, own tests in dnsDiagnose.test.tsx): here it only has to stay quiet
    getDnsStats: () => Promise.resolve({ host_id: "h1", available: false, reason: "not_running", queries: null, cache_hits: null, cache_misses: null, hit_ratio: null }),
    listHosts: () => Promise.resolve([]),
    // P2-12: the card "Upstreams and effective names" (own tests in dnsLiveDiag.test.tsx): here it only has to stay quiet
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: ["hosts.read"], read_only: true }),
    // P2-08: the course under the statistics (own tests in dnsUsage.test.tsx): here it only has to stay quiet
    getDnsUsage: () => Promise.resolve({ host_id: "h1", sampler_enabled: true, sampled_at: null, fresh: false, queries_total: null, cache_hits_total: null, hit_ratio: null, points: [] }),
    getDnsUpstreams: () => Promise.resolve({ host_id: "h1", status: "none", rows: [] }),
  },
}));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
// The global search opens the page with ?q=<name>; the panel only reads it.
let search = "";
vi.mock("next/navigation", () => ({ useSearchParams: () => new URLSearchParams(search) }));
// The text of a key plus its parameters, so a test can see which values went into a sentence.
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({
    language: "en", locale: "en-GB", setLanguage: () => {},
    t: (key: string, params?: Record<string, string | number>) => (params ? `${key} ${Object.values(params).join("|")}` : key),
    ts: (s: string) => s,
    errorMessage: (_e: unknown, fallback = "common.requestFailed") => fallback,
  }),
}));
// The forward lists are generic components with their own tests; here only that the right kinds are mounted.
vi.mock("@/components/NetworkObjectSection", () => ({
  NetworkObjectSection: (p: { kind: string; readOnly: boolean }) => <div data-testid={`obj-${p.kind}`} data-readonly={String(p.readOnly)} />,
}));

import { DnsPanel } from "@/components/network/DnsPanel";
import { ApiError } from "@/lib/api";

const network: HostNetwork = {
  host_id: "h1", host_name: "fw", interfaces: [], vlans: [], vips: [], gateways: [], routes: [],
  dns_hosts: [
    { uuid: "d1", hostname: "host-a", domain: "example.test", record_type: "A", server: "192.0.2.10", enabled: true, description: "web" },
    { uuid: "d2", hostname: "host-c", domain: "example.test", record_type: "TXT", server: "", enabled: false, description: "" },
  ],
  dhcp_hosts: [], kea_subnets: [], kea_reservations: [], dhcp_ranges: [],
  management_device: null, can_configure_interfaces: true, unavailable: [],
};
const empty: HostNetwork = { ...network, dns_hosts: [] };

const minutesAgo = (m: number) => new Date(Date.now() - m * 60_000).toISOString();
const secondsAgo = (s: number) => new Date(Date.now() - s * 1000).toISOString();

const inventory = (over: Partial<HostDns> = {}): HostDns => ({
  host_id: "h1", host_name: "fw", fetched_at: minutesAgo(3), source: "settings", error: null, unavailable: [],
  overrides: [{
    uuid: "d1", enabled: true, hostname: "host-a", domain: "example.test", rr: "A", server: "192.0.2.10", mx: "", mxprio: null, ttl: null, txtdata: "",
    addptr: true, description: "web", aliases: [{ uuid: "a1", enabled: true, hostname: "www", domain: "example.test", description: "" }],
  }],
  forwards: [
    { uuid: "f1", kind: "forward", enabled: true, domain: "", server: "192.0.2.53", port: 53, verify: "", forward_tcp_upstream: false, forward_first: false, description: "" },
    { uuid: "f2", kind: "dot", enabled: true, domain: "", server: "198.51.100.53", port: 853, verify: "dns.example.test", forward_tcp_upstream: false, forward_first: false, description: "" },
  ],
  acls: [{ uuid: "c1", enabled: true, name: "lan", action: "allow", networks: ["192.0.2.0/24", "198.51.100.0/24"], description: "office" }],
  blocklists: [{ uuid: "b1", enabled: true, description: "ads", types: ["x", "y"], custom_lists: 1, allowlist_count: 2, blocklist_count: 3, wildcard_count: 4, source_nets: ["192.0.2.0/24"] }],
  settings: {
    enabled: true, port: 53, active_interfaces: [], dnssec: true, dns64: false, regdhcp: true, regdhcpstatic: false, regdhcpdomain: "lan.example.test",
    hideidentity: true, hideversion: true, prefetch: false, rebind_protection: true, privateaddress_count: 7, acl_default_action: "deny",
    forwarding_system_nameservers: false, query_logging: false,
  },
  dnsmasq: { enabled: false, port: 5353, regdhcp: false, regdhcpstatic: false },
  ...over,
});

beforeEach(() => {
  search = "";
  setViewport(1440);
  getHostDns.mockReset();
  refreshHostDns.mockReset();
});

describe("DnsPanel: entries", () => {
  it("lists the entries live with record type, address, the disabled badge and the alias names of the inventory", async () => {
    getHostDns.mockResolvedValue(inventory());
    render(<DnsPanel network={network} onChange={vi.fn()} readOnly={false} />);
    expect(screen.getByText("host-a")).toBeInTheDocument();
    expect(screen.getByText("192.0.2.10")).toBeInTheDocument();
    expect(screen.getByText("TXT")).toBeInTheDocument();
    expect(screen.getAllByText("common.statusDisabled")).toHaveLength(1);
    expect(await screen.findByText("network.dns.aliasLine www.example.test")).toBeInTheDocument();
    expect(getHostDns).toHaveBeenCalledWith("h1");
  });

  it("shows the empty text without entries and still offers the add button", async () => {
    getHostDns.mockResolvedValue(inventory({ overrides: [] }));
    const onChange = vi.fn();
    render(<DnsPanel network={empty} onChange={onChange} readOnly={false} />);
    expect(screen.getByText("network.empty")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /network.rowAdd/ }));
    expect(onChange).toHaveBeenCalledWith({ kind: "dns_host", action: "add" });
    await screen.findByRole("heading", { name: "network.dns.acls" });
  });

  it("mounts the two forward lists as live lists of their kinds", async () => {
    getHostDns.mockResolvedValue(inventory());
    render(<DnsPanel network={network} onChange={vi.fn()} readOnly={false} />);
    expect(screen.getByTestId("obj-dns_forward")).toHaveAttribute("data-readonly", "false");
    expect(screen.getByTestId("obj-dns_dot")).toBeInTheDocument();
    await screen.findByRole("heading", { name: "network.dns.acls" });
  });

  it("gives a read-only account no write buttons", async () => {
    getHostDns.mockResolvedValue(inventory());
    render(<DnsPanel network={network} onChange={vi.fn()} readOnly />);
    expect(screen.getByRole("button", { name: /network.rowAdd/ })).toBeDisabled();
    expect(screen.getByTestId("obj-dns_forward")).toHaveAttribute("data-readonly", "true");
    // the row actions of the entries are disabled too
    for (const edit of screen.getAllByRole("button", { name: /network.rowEdit/ })) expect(edit).toBeDisabled();
    // the inventory cards have no write buttons at all: no add, edit or delete button inside them
    const acl = (await screen.findByRole("heading", { name: "network.dns.acls" })).closest("[id=dns-acls]") as HTMLElement;
    expect(within(acl).queryAllByRole("button").filter((b) => /rowAdd|rowEdit|rowDelete/.test(b.getAttribute("aria-label") ?? b.textContent ?? ""))).toHaveLength(0);
  });
});

describe("DnsPanel: inventory cards", () => {
  it("shows access lists, blocklists (counts only) and settings read-only", async () => {
    getHostDns.mockResolvedValue(inventory());
    render(<DnsPanel network={network} onChange={vi.fn()} readOnly={false} />);
    expect(await screen.findByText("lan")).toBeInTheDocument();
    expect(screen.getByText("192.0.2.0/24, 198.51.100.0/24")).toBeInTheDocument();
    expect(screen.getByText("network.dns.aclDefault deny")).toBeInTheDocument();
    expect(screen.getByText("ads")).toBeInTheDocument();
    expect(screen.queryByText("network.dns.manageInOpnsense")).toBeNull();      // 1.44 (P2-18): the blocklists are not "managed in OPNsense" any more
    const settings = screen.getByTestId("dns-settings");
    expect(within(settings).getByText("lan.example.test")).toBeInTheDocument();
    expect(within(settings).getByText("network.dns.privateRanges 7")).toBeInTheDocument();
    expect(within(settings).getByText("network.dns.allInterfaces")).toBeInTheDocument();
    expect(within(screen.getByTestId("dns-dnsmasq")).getByText("5353")).toBeInTheDocument();
  });

  it("says honestly what the firewall did not deliver instead of showing an empty list", async () => {
    getHostDns.mockResolvedValue(inventory({ source: "search_fallback", acls: [], blocklists: [], settings: null, dnsmasq: null, unavailable: ["forwards", "acls", "blocklists", "settings", "dnsmasq"] }));
    render(<DnsPanel network={network} onChange={vi.fn()} readOnly={false} />);
    await waitFor(() => expect(screen.getAllByTestId("dns-unavailable").length).toBeGreaterThanOrEqual(4));
    expect(screen.getAllByText("network.dns.unavailable").length).toBeGreaterThanOrEqual(4);
    expect(screen.queryByText("network.dns.noAcls")).not.toBeInTheDocument();
    expect(screen.getByText("network.dns.fallback")).toBeInTheDocument();
  });

  it("shows empty lists as empty (the firewall delivered them)", async () => {
    getHostDns.mockResolvedValue(inventory({ acls: [], blocklists: [] }));
    render(<DnsPanel network={network} onChange={vi.fn()} readOnly={false} />);
    expect(await screen.findByText("network.dns.noAcls")).toBeInTheDocument();
    expect(screen.getByText("network.dns.noBlocklists")).toBeInTheDocument();
    expect(screen.queryByTestId("dns-unavailable")).not.toBeInTheDocument();
  });

  it("shows the reason when the firewall was never read and no cards at all", async () => {
    getHostDns.mockResolvedValue(inventory({ fetched_at: null, error: "unreachable", overrides: [], forwards: [], acls: [], blocklists: [], settings: null, dnsmasq: null }));
    render(<DnsPanel network={network} onChange={vi.fn()} readOnly={false} />);
    expect(await screen.findByTestId("dns-never-read")).toHaveTextContent("network.dns.readError.unreachable");
    expect(screen.queryByRole("heading", { name: "network.dns.acls" })).not.toBeInTheDocument();
  });

  it("keeps the older data and marks a failed last reading", async () => {
    getHostDns.mockResolvedValue(inventory({ error: "forbidden" }));
    render(<DnsPanel network={network} onChange={vi.fn()} readOnly={false} />);
    expect(await screen.findByText("network.dns.lastFailed")).toBeInTheDocument();
    expect(screen.getByText("lan")).toBeInTheDocument();
  });
});

describe("DnsPanel: errors", () => {
  it("answers 403 with the missing-right note, no refresh button, and keeps the entries", async () => {
    getHostDns.mockRejectedValue(new ApiError(403, "no", "PERMISSION_MISSING"));
    render(<DnsPanel network={network} onChange={vi.fn()} readOnly={false} />);
    expect(await screen.findByTestId("dns-forbidden")).toHaveTextContent("network.dns.forbidden");
    expect(screen.queryByRole("button", { name: "network.dns.refresh" })).not.toBeInTheDocument();
    expect(screen.getByText("host-a")).toBeInTheDocument();
  });

  it("answers another failure with the load-failed note and lets you try again", async () => {
    getHostDns.mockRejectedValue(new ApiError(502, "down"));
    render(<DnsPanel network={network} onChange={vi.fn()} readOnly={false} />);
    expect(await screen.findByTestId("dns-failed")).toBeInTheDocument();
    refreshHostDns.mockResolvedValue(inventory({ fetched_at: secondsAgo(1) }));
    fireEvent.click(screen.getByRole("button", { name: "network.dns.refresh" }));
    expect(await screen.findByRole("heading", { name: "network.dns.acls" })).toBeInTheDocument();
    expect(screen.queryByTestId("dns-failed")).not.toBeInTheDocument();
  });
});

describe("DnsPanel: refresh", () => {
  it("reads the firewall again and says so when the data is new", async () => {
    getHostDns.mockResolvedValue(inventory({ fetched_at: minutesAgo(10) }));
    refreshHostDns.mockResolvedValue(inventory({ fetched_at: secondsAgo(1) }));
    render(<DnsPanel network={network} onChange={vi.fn()} readOnly={false} />);
    await screen.findByRole("heading", { name: "network.dns.acls" });
    fireEvent.click(screen.getByRole("button", { name: "network.dns.refresh" }));
    expect(await screen.findByText("network.dns.refreshed")).toBeInTheDocument();
    expect(refreshHostDns).toHaveBeenCalledWith("h1");
    expect(screen.getByTestId("dns-age")).toHaveTextContent("network.dns.age.justNow");
  });

  it("explains the throttle with the seconds left when the server returns the copy it just read", async () => {
    const same = inventory({ fetched_at: secondsAgo(20) });
    getHostDns.mockResolvedValue(same);
    refreshHostDns.mockResolvedValue({ ...same });
    render(<DnsPanel network={network} onChange={vi.fn()} readOnly={false} />);
    await screen.findByRole("heading", { name: "network.dns.acls" });
    fireEvent.click(screen.getByRole("button", { name: "network.dns.refresh" }));
    const notice = await screen.findByTestId("dns-notice");
    expect(notice).toHaveTextContent("network.dns.throttled");
    const seconds = Number(notice.textContent!.replace("network.dns.throttled", "").trim());
    expect(seconds).toBeGreaterThanOrEqual(38);
    expect(seconds).toBeLessThanOrEqual(40);
    expect(screen.queryByText("network.dns.refreshed")).not.toBeInTheDocument();
  });

  it("explains the throttle without a time when the copy is older than a minute (a recent failed attempt)", async () => {
    const same = inventory({ fetched_at: minutesAgo(5), error: "unreachable" });
    getHostDns.mockResolvedValue(same);
    refreshHostDns.mockResolvedValue({ ...same });
    render(<DnsPanel network={network} onChange={vi.fn()} readOnly={false} />);
    await screen.findByRole("heading", { name: "network.dns.acls" });
    fireEvent.click(screen.getByRole("button", { name: "network.dns.refresh" }));
    expect(await screen.findByTestId("dns-notice")).toHaveTextContent("network.dns.throttledSoon");
  });

  it("treats a 429 like the throttle", async () => {
    getHostDns.mockResolvedValue(inventory());
    refreshHostDns.mockRejectedValue(new ApiError(429, "slow down"));
    render(<DnsPanel network={network} onChange={vi.fn()} readOnly={false} />);
    await screen.findByRole("heading", { name: "network.dns.acls" });
    fireEvent.click(screen.getByRole("button", { name: "network.dns.refresh" }));
    expect(await screen.findByTestId("dns-notice")).toHaveTextContent("network.dns.throttledSoon");
  });

  it("reports a firewall that could not be read and keeps the old copy on screen", async () => {
    getHostDns.mockResolvedValue(inventory({ fetched_at: minutesAgo(10) }));
    refreshHostDns.mockResolvedValue(inventory({ fetched_at: minutesAgo(10), error: "unreachable" }));
    render(<DnsPanel network={network} onChange={vi.fn()} readOnly={false} />);
    await screen.findByRole("heading", { name: "network.dns.acls" });
    fireEvent.click(screen.getByRole("button", { name: "network.dns.refresh" }));
    expect(await screen.findByTestId("dns-notice")).toHaveTextContent("network.dns.refreshFailed network.dns.readError.unreachable");
    expect(screen.getByText("lan")).toBeInTheDocument();
  });

  it("works for a read-only account (a refresh only reads)", async () => {
    getHostDns.mockResolvedValue(inventory());
    render(<DnsPanel network={network} onChange={vi.fn()} readOnly />);
    await screen.findByRole("heading", { name: "network.dns.acls" });
    expect(screen.getByRole("button", { name: "network.dns.refresh" })).toBeEnabled();
  });

  it("reads again quietly after a change on the page (reloadKey), so alias lines are not a quarter of an hour old", async () => {
    getHostDns.mockResolvedValue(inventory());
    refreshHostDns.mockResolvedValue(inventory());
    const view = render(<DnsPanel network={network} onChange={vi.fn()} readOnly={false} reloadKey={0} />);
    await screen.findByRole("heading", { name: "network.dns.acls" });
    expect(refreshHostDns).not.toHaveBeenCalled();
    view.rerender(<DnsPanel network={network} onChange={vi.fn()} readOnly={false} reloadKey={1} />);
    await waitFor(() => expect(refreshHostDns).toHaveBeenCalledTimes(1));
    expect(screen.queryByTestId("dns-notice")).not.toBeInTheDocument();
  });
});

describe("DnsPanel: small screen", () => {
  it("renders the same sections as cards on a phone", async () => {
    setViewport(375, { coarse: true });
    getHostDns.mockResolvedValue(inventory());
    render(<DnsPanel network={network} onChange={vi.fn()} readOnly={false} />);
    expect(await screen.findByRole("heading", { name: "network.dns.acls" })).toBeInTheDocument();
    expect(screen.getByText("host-a")).toBeInTheDocument();
    expect(screen.getByTestId("dns-settings")).toBeInTheDocument();
  });
});

describe("DnsPanel: filter from the URL (?q=)", () => {
  const filterBox = () => screen.getByRole("searchbox", { name: "network.dns.filter.label" }) as HTMLInputElement;

  it("shows every entry and an empty filter without ?q=", async () => {
    getHostDns.mockResolvedValue(inventory());
    render(<DnsPanel network={network} onChange={vi.fn()} readOnly={false} />);
    expect(filterBox().value).toBe("");
    expect(screen.getByText("host-a")).toBeInTheDocument();
    expect(screen.getByText("host-c")).toBeInTheDocument();
    await screen.findByRole("heading", { name: "network.dns.acls" });
  });

  it("starts the filter with the name of the link and shows only the matching entry", async () => {
    search = "host=h1&q=host-c.example.test";
    getHostDns.mockResolvedValue(inventory());
    render(<DnsPanel network={network} onChange={vi.fn()} readOnly={false} />);
    expect(filterBox().value).toBe("host-c.example.test");
    await screen.findByRole("heading", { name: "network.dns.acls" });
    expect(screen.getByText("host-c")).toBeInTheDocument();
    expect(screen.queryByText("host-a")).not.toBeInTheDocument();
  });

  it("finds the entry of an alias name once the inventory (which knows the aliases) is there, without a flash of 'no match'", async () => {
    search = "q=www.example.test";
    let release: (d: HostDns) => void = () => undefined;
    getHostDns.mockReturnValue(new Promise<HostDns>((resolve) => { release = resolve; }));
    render(<DnsPanel network={network} onChange={vi.fn()} readOnly={false} />);
    expect(screen.queryByText("network.dns.filter.noMatch")).not.toBeInTheDocument();
    expect(screen.queryByText("host-a")).not.toBeInTheDocument();
    release(inventory());
    expect(await screen.findByText("host-a")).toBeInTheDocument();
    expect(screen.queryByText("host-c")).not.toBeInTheDocument();
    expect(screen.queryByText("network.dns.filter.noMatch")).not.toBeInTheDocument();
  });

  it("says so when nothing matches and still offers the add button", async () => {
    search = "q=nothing.example.test";
    getHostDns.mockResolvedValue(inventory());
    render(<DnsPanel network={network} onChange={vi.fn()} readOnly={false} />);
    await screen.findByRole("heading", { name: "network.dns.acls" });
    expect(screen.getByText("network.dns.filter.noMatch")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /network.rowAdd/ })).toBeEnabled();
  });

  it("can be changed and cleared, and the address bar is never written", async () => {
    search = "q=host-c.example.test";
    getHostDns.mockResolvedValue(inventory());
    const push = vi.spyOn(window.history, "pushState");
    const replace = vi.spyOn(window.history, "replaceState");
    try {
      render(<DnsPanel network={network} onChange={vi.fn()} readOnly={false} />);
      await screen.findByRole("heading", { name: "network.dns.acls" });
      push.mockClear();
      replace.mockClear();
      fireEvent.change(filterBox(), { target: { value: " HOST-A " } });
      expect(screen.getByText("host-a")).toBeInTheDocument();
      expect(screen.queryByText("host-c")).not.toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "common.resetFilters" }));
      expect(filterBox().value).toBe("");
      expect(screen.getByText("host-c")).toBeInTheDocument();
      expect(push).not.toHaveBeenCalled();
      expect(replace).not.toHaveBeenCalled();
    } finally {
      push.mockRestore();
      replace.mockRestore();
    }
  });

  it("takes over a new ?q= while the page stays open (another hit of the global search)", async () => {
    search = "q=host-c.example.test";
    getHostDns.mockResolvedValue(inventory());
    const { rerender } = render(<DnsPanel network={network} onChange={vi.fn()} readOnly={false} />);
    await screen.findByRole("heading", { name: "network.dns.acls" });
    fireEvent.change(filterBox(), { target: { value: "typed by hand" } });
    search = "q=host-a.example.test";
    rerender(<DnsPanel network={network} onChange={vi.fn()} readOnly={false} />);
    await waitFor(() => expect(filterBox().value).toBe("host-a.example.test"));
    expect(screen.getByText("host-a")).toBeInTheDocument();
    expect(screen.queryByText("host-c")).not.toBeInTheDocument();
  });

  it("keeps the write buttons of a visible entry working while filtered", async () => {
    search = "q=host-a.example.test";
    getHostDns.mockResolvedValue(inventory());
    const onChange = vi.fn();
    render(<DnsPanel network={network} onChange={onChange} readOnly={false} />);
    await screen.findByRole("heading", { name: "network.dns.acls" });
    fireEvent.click(screen.getAllByRole("button", { name: /network.rowEdit/ })[0]);
    expect(onChange).toHaveBeenCalledWith({ kind: "dns_host", action: "set", uuid: "d1" });
  });
});
