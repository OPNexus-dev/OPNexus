import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import type { DnsResolveResponse, DnsStats, HostDns } from "@/lib/dns";

const getDnsStats = vi.fn();
const resolveDns = vi.fn();
const testDnsBlocklist = vi.fn();
const listHosts = vi.fn();
let cannotProbe = false;
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: {
    getDnsStats: (...a: unknown[]) => getDnsStats(...a),
    resolveDns: (...a: unknown[]) => resolveDns(...a),
    testDnsBlocklist: (...a: unknown[]) => testDnsBlocklist(...a),
    listHosts: (...a: unknown[]) => listHosts(...a),
  },
}));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => cannotProbe, useReadOnlyFor: () => cannotProbe }));
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({
    language: "en", locale: "en-GB", setLanguage: () => {},
    t: (key: string, params?: Record<string, string | number>) => (params ? `${key} ${Object.values(params).join("|")}` : key),
    ts: (s: string) => s,
    errorMessage: (e: unknown, fallback = "common.requestFailed") => (e instanceof Error && e.message.startsWith("code:") ? e.message : fallback),
  }),
}));

import { DnsDiagnose } from "@/components/network/DnsDiagnose";

const host = (id: string, name: string, cluster: string | null = null, enabled = true) => ({ id, name, cluster_name: cluster, enabled });
const stats = (over: Partial<DnsStats> = {}): DnsStats => ({
  host_id: "h1", available: true, reason: null, queries: 95490, cache_hits: 84800, cache_misses: 10690, hit_ratio: 0.8881, ...over,
});
const answer = (ip: string) => `host-a.example.test.\t300\tIN\tA\t${ip}`;
const response = (over: Partial<DnsResolveResponse> = {}): DnsResolveResponse => ({
  name: "host-a.example.test", server: "", results: [
    { host_id: "h1", host_name: "fw-1", ok: true, error: null, records: { A: { answers: [answer("192.0.2.10")], query_time: "12 msec", server: "192.0.2.1" } } },
    { host_id: "h2", host_name: "fw-2", ok: true, error: null, records: { A: { answers: [answer("192.0.2.10")], query_time: "7 msec", server: "192.0.2.1" } } },
  ], ...over,
});
const inventory = (over: Partial<HostDns> = {}): HostDns => ({
  host_id: "h1", host_name: "fw-1", fetched_at: new Date().toISOString(), source: "settings", error: null, unavailable: [], overrides: [], acls: [], settings: null, dnsmasq: null,
  forwards: [
    { uuid: "f1", kind: "forward", enabled: true, domain: "", server: "192.0.2.53", port: 53, verify: "", forward_tcp_upstream: false, forward_first: false, description: "" },
    { uuid: "f2", kind: "dot", enabled: true, domain: "", server: "198.51.100.53", port: 853, verify: "dns.example.test", forward_tcp_upstream: false, forward_first: false, description: "" },
    { uuid: "f3", kind: "forward", enabled: true, domain: "internal", server: "127.0.0.1", port: 53053, verify: "", forward_tcp_upstream: false, forward_first: false, description: "" },
  ],
  blocklists: [{ uuid: "b1", enabled: true, description: "ads", types: [], custom_lists: 0, allowlist_count: 0, blocklist_count: 0, wildcard_count: 0, source_nets: [] }],
  ...over,
});

beforeEach(() => {
  setViewport(1440);
  cannotProbe = false;
  for (const m of [getDnsStats, resolveDns, testDnsBlocklist, listHosts]) m.mockReset();
  getDnsStats.mockResolvedValue(stats());
  listHosts.mockResolvedValue([host("h1", "fw-1", "pair"), host("h2", "fw-2", "pair"), host("h3", "fw-3"), host("h4", "fw-off", null, false)]);
});

const renderIt = (dns: HostDns | null = inventory()) => render(<DnsDiagnose hostId="h1" dns={dns} />);

describe("DnsDiagnose: statistics", () => {
  it("shows the four numbers with the ratio as a percentage", async () => {
    renderIt();
    expect(await screen.findByTestId("dns-stat-queries")).toHaveTextContent("95,490");
    expect(screen.getByTestId("dns-stat-cacheHits")).toHaveTextContent("84,800");
    expect(screen.getByTestId("dns-stat-cacheMisses")).toHaveTextContent("10,690");
    expect(screen.getByTestId("dns-stat-hitRatio")).toHaveTextContent("88.8 %");
    expect(getDnsStats).toHaveBeenCalledWith("h1");
  });

  it("reads again on request", async () => {
    renderIt();
    await screen.findByTestId("dns-stat-queries");
    fireEvent.click(screen.getByRole("button", { name: "network.dns.diag.stats.reload" }));
    await waitFor(() => expect(getDnsStats).toHaveBeenCalledTimes(2));
  });

  it("gives the reason instead of numbers when there are none, also for a refused or failed call", async () => {
    getDnsStats.mockResolvedValue(stats({ available: false, reason: "not_running", queries: null, cache_hits: null, cache_misses: null, hit_ratio: null }));
    const first = renderIt();
    expect(await screen.findByTestId("dns-stats-reason")).toHaveTextContent("network.dns.diag.stats.reason.not_running");
    expect(screen.queryByTestId("dns-stat-queries")).not.toBeInTheDocument();
    first.unmount();
    getDnsStats.mockRejectedValue(new Error("boom"));
    renderIt();
    expect(await screen.findByTestId("dns-stats-reason")).toHaveTextContent("network.dns.diag.stats.reason.unreachable");
  });

  it("shows a dash for a ratio without queries", async () => {
    getDnsStats.mockResolvedValue(stats({ queries: 0, cache_hits: 0, cache_misses: 0, hit_ratio: null }));
    renderIt();
    expect(await screen.findByTestId("dns-stat-hitRatio")).toHaveTextContent("–");
  });
});

describe("DnsDiagnose: resolve a name", () => {
  async function fill(name = "host-a.example.test") {
    await screen.findByText("fw-2");
    fireEvent.change(screen.getByRole("textbox", { name: /network.dns.diag.resolve.name/ }), { target: { value: name } });
  }

  it("starts with this firewall, lists only firewalls that are switched on and sends the picked ones", async () => {
    resolveDns.mockResolvedValue(response());
    renderIt();
    await fill();
    expect(screen.queryByText("fw-off")).not.toBeInTheDocument();
    const group = screen.getByRole("group", { name: "network.dns.diag.resolve.hosts" });
    expect(within(group).getByRole("checkbox", { name: "fw-1" })).toBeChecked();
    expect(within(group).getByRole("checkbox", { name: "fw-2" })).not.toBeChecked();
    fireEvent.click(within(group).getByRole("checkbox", { name: "fw-2" }));
    fireEvent.click(screen.getByRole("button", { name: "network.dns.diag.resolve.run" }));
    await screen.findByTestId("dns-resolve-result");
    expect(resolveDns).toHaveBeenCalledWith({ name: "host-a.example.test", host_ids: ["h1", "h2"] });
  });

  it("keeps list semantics intact: the firewall picker is a group of plain items, no list item outside a list (axe listitem, live 1.44)", async () => {
    renderIt();
    await fill();
    const group = screen.getByRole("group", { name: "network.dns.diag.resolve.hosts" });
    // role="group" on a <ul> removes its list role, so its <li> children were list items without a list (axe "listitem", every DNS page)
    expect(group.tagName).not.toBe("UL");
    expect(group.querySelectorAll("li")).toHaveLength(0);
    // the three small text buttons are at least 24 px high (axe "target-size")
    for (const name of ["network.dns.diag.resolve.selectCluster", "network.dns.diag.resolve.selectNone"]) {
      expect(screen.getByRole("button", { name }).className).toContain("min-h-6");
    }
    expect(screen.getByRole("button", { name: /network.dns.diag.resolve.selectAll/ }).className).toContain("min-h-6");
  });

  it("selects the cluster, all firewalls and none", async () => {
    renderIt();
    await fill();
    const group = screen.getByRole("group", { name: "network.dns.diag.resolve.hosts" });
    const checked = () => within(group).getAllByRole("checkbox").filter((c) => (c as HTMLInputElement).checked).map((c) => c.getAttribute("aria-label") ?? c.parentElement?.textContent);
    fireEvent.click(screen.getByRole("button", { name: "network.dns.diag.resolve.selectCluster" }));
    expect(checked()).toEqual(["fw-1", "fw-2"]);
    fireEvent.click(screen.getByRole("button", { name: /network.dns.diag.resolve.selectAll/ }));
    expect(checked()).toHaveLength(3);
    fireEvent.click(screen.getByRole("button", { name: "network.dns.diag.resolve.selectNone" }));
    expect(checked()).toHaveLength(0);
    expect(screen.getByRole("button", { name: "network.dns.diag.resolve.run" })).toBeDisabled();
  });

  it("cannot pick more than 20 firewalls", async () => {
    listHosts.mockResolvedValue(Array.from({ length: 25 }, (_, i) => host(i === 0 ? "h1" : `x${i}`, `fw-${i}`)));
    renderIt();
    await screen.findByText("fw-24");
    fireEvent.click(screen.getByRole("button", { name: /network.dns.diag.resolve.selectAll/ }));
    const boxes = within(screen.getByRole("group", { name: "network.dns.diag.resolve.hosts" })).getAllByRole("checkbox") as HTMLInputElement[];
    expect(boxes.filter((b) => b.checked)).toHaveLength(20);
    expect(boxes.filter((b) => !b.checked).every((b) => b.disabled)).toBe(true);
    expect(screen.getByText("network.dns.diag.resolve.tooMany 20")).toBeInTheDocument();
  });

  it("shows the answers per firewall and says they are the same", async () => {
    resolveDns.mockResolvedValue(response());
    renderIt();
    await fill();
    fireEvent.click(screen.getByRole("button", { name: "network.dns.diag.resolve.run" }));
    const result = await screen.findByTestId("dns-resolve-result");
    expect(within(result).getAllByText(/192\.0\.2\.10/)).toHaveLength(2);
    expect(within(result).getByText("network.dns.diag.resolve.same")).toBeInTheDocument();
    expect(within(result).getByText("12 msec")).toBeInTheDocument();
  });

  it("flags answers that differ and names a firewall that did not answer", async () => {
    const r = response();
    r.results[1].records.A.answers = [answer("192.0.2.99")];
    r.results.push({ host_id: "h3", host_name: "fw-3", ok: false, error: "unreachable", records: {} });
    resolveDns.mockResolvedValue(r);
    renderIt();
    await fill();
    fireEvent.click(screen.getByRole("button", { name: "network.dns.diag.resolve.run" }));
    const result = await screen.findByTestId("dns-resolve-result");
    expect(within(result).getByText("network.dns.diag.resolve.differs")).toBeInTheDocument();
    expect(within(result).getByText("network.dns.diag.resolve.error.unreachable")).toBeInTheDocument();
  });

  it("shows the message of a refused test and no result", async () => {
    resolveDns.mockRejectedValue(new Error("code:DNS_DIAGNOSTICS_THROTTLED"));
    renderIt();
    await fill();
    fireEvent.click(screen.getByRole("button", { name: "network.dns.diag.resolve.run" }));
    expect(await screen.findByTestId("dns-resolve-error")).toHaveTextContent("code:DNS_DIAGNOSTICS_THROTTLED");
    expect(screen.queryByTestId("dns-resolve-result")).not.toBeInTheDocument();
  });

  it("is switched off without the right to run tests, but the statistics stay", async () => {
    cannotProbe = true;
    renderIt();
    expect(await screen.findByTestId("dns-stat-queries")).toBeInTheDocument();
    expect(screen.getByRole("textbox", { name: /network.dns.diag.resolve.name/ })).toBeDisabled();
    expect(screen.getByRole("button", { name: "network.dns.diag.resolve.run" })).toBeDisabled();
    expect(screen.getByTestId("dns-diag-noright")).toBeInTheDocument();
    expect(screen.getByRole("textbox", { name: /network.dns.diag.blocklist.domain/ })).toBeDisabled();
  });
});

describe("DnsDiagnose: test a forward", () => {
  const testButtons = () => screen.getAllByRole("button", { name: /network.dns.diag.forward.test/ });

  it("asks for a name first", async () => {
    renderIt();
    await screen.findByTestId("dns-stat-queries");
    for (const b of testButtons()) expect(b).toBeDisabled();
  });

  it("asks the server of a plain forward on this firewall and shows the result with that server", async () => {
    resolveDns.mockResolvedValue(response({ server: "192.0.2.53", results: [response().results[0]] }));
    renderIt();
    fireEvent.change(await screen.findByRole("textbox", { name: /network.dns.diag.resolve.name/ }), { target: { value: "host-a.example.test" } });
    const buttons = testButtons();
    expect(buttons).toHaveLength(3);
    expect(buttons[0]).toBeEnabled();                 // the plain forward on port 53
    expect(buttons[1]).toBeDisabled();                // DNS over TLS
    expect(buttons[1].getAttribute("aria-label")).toContain("network.dns.diag.forward.blocked.dot");
    expect(buttons[2]).toBeDisabled();                // another port
    expect(buttons[2].getAttribute("aria-label")).toContain("network.dns.diag.forward.blocked.port");
    fireEvent.click(buttons[0]);
    expect(await screen.findByText("network.dns.diag.resolve.viaServer 192.0.2.53")).toBeInTheDocument();
    expect(resolveDns).toHaveBeenCalledWith({ name: "host-a.example.test", host_ids: ["h1"], server: "192.0.2.53" });
  });

  it("says so when the firewall has no forwards", async () => {
    renderIt(inventory({ forwards: [] }));
    expect(await screen.findByText("network.dns.diag.forward.none")).toBeInTheDocument();
  });
});

describe("DnsDiagnose: blocklist test", () => {
  it("is only there with an active blocklist policy", async () => {
    const first = renderIt(inventory({ blocklists: [] }));
    await screen.findByTestId("dns-stat-queries");
    expect(screen.queryByTestId("dns-blocklist-test")).not.toBeInTheDocument();
    first.unmount();
    renderIt(null);
    await screen.findByTestId("dns-stat-queries");
    expect(screen.queryByTestId("dns-blocklist-test")).not.toBeInTheDocument();
    const off = inventory();
    off.blocklists[0].enabled = false;
    render(<DnsDiagnose hostId="h1" dns={off} />);
    expect(screen.queryAllByTestId("dns-blocklist-test")).toHaveLength(0);
  });

  it("shows blocked or not blocked, without a policy name (the firewall names none)", async () => {
    testDnsBlocklist.mockResolvedValueOnce({ domain: "ads.example.test", blocked: true }).mockResolvedValueOnce({ domain: "fine.example.test", blocked: false });
    renderIt();
    const input = await screen.findByRole("textbox", { name: /network.dns.diag.blocklist.domain/ });
    fireEvent.change(input, { target: { value: "ads.example.test" } });
    fireEvent.click(screen.getByRole("button", { name: "network.dns.diag.blocklist.run" }));
    const result = await screen.findByTestId("dns-blocklist-result");
    expect(result).toHaveTextContent("network.dns.diag.blocklist.blocked");
    expect(result).not.toHaveTextContent("blocklist.policy");
    expect(testDnsBlocklist).toHaveBeenCalledWith("h1", "ads.example.test");
    fireEvent.change(input, { target: { value: "fine.example.test" } });
    fireEvent.click(screen.getByRole("button", { name: "network.dns.diag.blocklist.run" }));
    await waitFor(() => expect(screen.getByTestId("dns-blocklist-result")).toHaveTextContent("network.dns.diag.blocklist.notBlocked"));
    expect(screen.getByTestId("dns-blocklist-result")).not.toHaveTextContent("policy");
  });

  it("shows the message of a refused test", async () => {
    testDnsBlocklist.mockRejectedValue(new Error("code:DNS_NO_ACTIVE_BLOCKLIST"));
    renderIt();
    fireEvent.change(await screen.findByRole("textbox", { name: /network.dns.diag.blocklist.domain/ }), { target: { value: "x.example.test" } });
    fireEvent.click(screen.getByRole("button", { name: "network.dns.diag.blocklist.run" }));
    expect(await screen.findByTestId("dns-blocklist-error")).toHaveTextContent("DNS_NO_ACTIVE_BLOCKLIST");
  });
});
