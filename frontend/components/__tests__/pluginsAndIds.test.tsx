import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import type { IdsFleet, IdsState, PluginFleet, PluginRow } from "@/lib/plugins";

const getPluginFleet = vi.fn();
const getIdsFleet = vi.fn();
const routerReplace = vi.fn();
const router = { replace: routerReplace, push: vi.fn() };                        // one object, like the router of Next, so an effect that depends on it runs once
vi.mock("next/navigation", () => ({ useRouter: () => router }));
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: {
    getPluginFleet: (...a: unknown[]) => getPluginFleet(...a), getIdsFleet: (...a: unknown[]) => getIdsFleet(...a),
    me: () => Promise.resolve({ permissions: ["maintenance.plan", "maintenance.execute"] }),        // the page asks what the account may do (1.47 B-4: the lock on the job buttons)
    listPluginJobs: () => Promise.resolve({ jobs: [] }),
  },
}));
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({
    language: "en", locale: "en-GB", setLanguage: () => {},
    t: (key: string, params?: Record<string, string | number>) => (params ? `${key} ${Object.values(params).join("|")}` : key),
    ts: (s: string) => s,
    errorMessage: (_e: unknown, fallback = "common.requestFailed") => fallback,
  }),
}));

import { PluginsPanel } from "@/components/plugins/PluginsPanel";
import { IdsPanel } from "@/components/plugins/IdsPanel";
import { PluginPairCard } from "@/components/plugins/PluginPairCard";
import PluginsPage from "@/app/plugins/page";
import { missingIdsParts, pairDifferenceCount, pluginTabFromQuery, visiblePluginRows } from "@/lib/plugins";

const host = (id: string, name: string, over: Partial<PluginFleet["hosts"][number]> = {}) =>
  ({ host_id: id, host_name: name, cluster_name: "pair", status: "ok" as const, privilege: null, fetched_at: null, installed: 1, ...over });
const row = (name: string, a: [string, string], b: [string, string], flags: PluginRow["flags"] = []): PluginRow => ({
  name, comment: `${name} comment`, flags,
  cells: { a: { state: a[0] as "installed", version: a[1], locked: false }, b: { state: b[0] as "installed", version: b[1], locked: false } },
});
const fleet = (over: Partial<PluginFleet> = {}): PluginFleet => ({
  hosts: [host("a", "fw-a"), host("b", "fw-b")],
  plugins: [row("os-acme", ["installed", "4.9"], ["installed", "4.9"]), row("os-isc-dhcp", ["installed", "1.0"], ["absent", ""], ["pair_missing"])],
  findings: [{ cluster_name: "pair", kind: "missing", plugin: "os-isc-dhcp", hosts: [
    { host_id: "a", host_name: "fw-a", state: "installed", version: "1.0", locked: false }, { host_id: "b", host_name: "fw-b", state: "absent", version: "", locked: false }] }],
  privilege: "page-system-firmware-manualupdate", ...over,
});

const ids = (over: Partial<IdsState> = {}): IdsState => ({
  host_id: "a", host_name: "fw-a", cluster_name: "pair", status: "ok", privilege: null, fetched_at: null,
  sections: { service: "ok", settings: "ok", rulesets: "ok", policies: "ok", rules: "ok" }, partial: false, reasons: {}, service: "running", enabled: true, mode: "ids", mode_name: "pcap",
  interfaces: ["WAN"], promiscuous: false, pattern_matcher: "Vectorscan", detect_profile: "Medium", update_scheduled: true,
  rulesets: [{ name: "abuse.ch", filename: "abuse.rules", enabled: true, updated: "2026-12-15 03:07" }], rulesets_total: 3, rulesets_enabled: 1, rulesets_not_downloaded: 0,
  rules_updated: "2026-12-15 03:07", rules_age_days: 1, rules_enabled: 41233, policies_total: 2, policies_enabled: 2, policies_drop: 1, ...over,
});
const idsFleet = (hosts: IdsState[], findings: IdsFleet["findings"] = []): IdsFleet => ({ hosts, findings, privilege: "page-services-ids", stale_days: 7 });

beforeEach(() => {
  window.history.replaceState(null, "", "/plugins");                       // the page writes the open tab into the address: every test starts on the plain page
  setViewport(1440);
  getPluginFleet.mockReset();
  getIdsFleet.mockReset();
  routerReplace.mockReset();
});

describe("PluginsPanel", () => {
  it("shows the matrix with one column per firewall, the versions, and the cell that is missing on the partner", () => {
    render(<PluginsPanel fleet={fleet()} error={false} />);
    const table = screen.getByRole("table", { name: "plugins.matrix.title" });
    const rows = within(table).getAllByRole("row");
    expect(rows).toHaveLength(3);
    expect(within(rows[0]).getByText("fw-a")).toBeInTheDocument();
    expect(within(rows[0]).getByText("fw-b")).toBeInTheDocument();
    expect(within(rows[1]).getAllByText("4.9")).toHaveLength(2);
    expect(within(rows[2]).getByText("plugins.cell.missing")).toBeInTheDocument();            // the node without the plugin, flagged
    expect(within(rows[2]).getByText("plugins.flag.pair_missing")).toBeInTheDocument();
    expect(screen.getByTestId("plugin-pair-findings")).toHaveTextContent("plugins.pair.missing os-isc-dhcp|fw-a|fw-b");
  });

  it("an empty cell outside the flagged pair is not shown as missing", () => {
    const f = fleet({ hosts: [host("a", "fw-a", { cluster_name: null }), host("b", "fw-b", { cluster_name: null })], findings: [],
      plugins: [row("os-x", ["installed", "1"], ["absent", ""], ["fleet_version"])] });
    render(<PluginsPanel fleet={f} error={false} />);
    expect(screen.queryByText("plugins.cell.missing")).not.toBeInTheDocument();
    expect(screen.getByTestId("plugin-pair-none")).toHaveTextContent("plugins.pair.noPairs");
  });

  it("filters to the differences and by search text", () => {
    render(<PluginsPanel fleet={fleet()} error={false} />);
    expect(screen.getByTestId("plugin-count")).toHaveTextContent("plugins.matrix.count 2");
    fireEvent.change(screen.getByRole("combobox", { name: "plugins.matrix.view" }), { target: { value: "diff" } });
    expect(screen.getByTestId("plugin-count")).toHaveTextContent("plugins.matrix.count 1");
    expect(screen.queryByText("os-acme")).not.toBeInTheDocument();
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "nothing-like-this" } });
    expect(screen.getByTestId("plugin-empty")).toHaveTextContent("plugins.matrix.noMatch");
  });

  it("names the missing right and the firewall, and shows 'right missing' in that column instead of a verdict", () => {
    const f = fleet({ hosts: [host("a", "fw-a"), host("b", "fw-b", { status: "forbidden", privilege: "page-system-firmware-manualupdate" })],
      plugins: [{ name: "os-x", comment: "", flags: [], cells: { a: { state: "installed", version: "1", locked: false }, b: { state: "unknown", version: "", locked: false } } }],
      findings: [{ cluster_name: "pair", kind: "unreadable", plugin: "", hosts: [{ host_id: "b", host_name: "fw-b", state: "unknown", version: "", locked: false }] }] });
    render(<PluginsPanel fleet={f} error={false} />);
    expect(screen.getByTestId("plugins-forbidden")).toHaveTextContent("plugins.read.forbiddenHint fw-b|plugins.privilege.firmware|page-system-firmware-manualupdate");
    expect(within(screen.getByRole("table", { name: "plugins.matrix.title" })).getByText("plugins.read.forbidden")).toBeInTheDocument();
    expect(screen.getByTestId("plugin-pair-findings")).toHaveTextContent("plugins.pair.unreadable fw-b");
  });

  it("says why a firewall could not be read: a timeout names the package mirror, a connect error the reachability, an unknown cause stays generic (live test B, F3)", () => {
    const f = fleet({ hosts: [host("a", "fw-a", { status: "unavailable", reason: "timeout" }), host("b", "fw-b", { status: "unavailable", reason: "connect" }),
      host("c", "fw-c", { status: "unavailable", reason: "http" }), host("d", "fw-d", { status: "unavailable", reason: "unusable" }), host("e", "fw-e", { status: "unavailable" })], findings: [] });
    render(<PluginsPanel fleet={f} error={false} />);
    expect(screen.getByTestId("plugins-unavailable-timeout")).toHaveTextContent("plugins.read.timeoutHint fw-a");
    expect(screen.getByTestId("plugins-unavailable-connect")).toHaveTextContent("plugins.read.connectHint fw-b");
    expect(screen.getByTestId("plugins-unavailable-http")).toHaveTextContent("plugins.read.httpHint fw-c");
    expect(screen.getByTestId("plugins-unavailable-other")).toHaveTextContent("plugins.read.unavailableHint fw-d, fw-e");
  });

  it("shows an error note when the fleet could not be loaded and a skeleton while loading", () => {
    const { rerender } = render(<PluginsPanel fleet={null} error />);
    expect(screen.getByTestId("plugins-failed")).toBeInTheDocument();
    rerender(<PluginsPanel fleet={null} error={false} />);
    expect(screen.queryByTestId("plugins-failed")).not.toBeInTheDocument();
  });

  it("at 375 px the matrix is the scrolling table itself, not cards that hide the comparison", () => {
    setViewport(375);
    render(<PluginsPanel fleet={fleet()} error={false} />);
    expect(screen.getByRole("table", { name: "plugins.matrix.title" })).toBeInTheDocument();
  });

  it("at 375 px a matrix that is wider than the card says that it scrolls (live test B F13)", () => {
    setViewport(375);
    render(<PluginsPanel fleet={fleet()} error={false} />);
    const region = screen.getByRole("table", { name: "plugins.matrix.title" }).closest("div.overflow-x-auto") as HTMLElement;
    Object.defineProperty(region, "scrollWidth", { configurable: true, value: 900 });
    Object.defineProperty(region, "clientWidth", { configurable: true, value: 300 });
    act(() => { region.dispatchEvent(new Event("scroll")); });
    expect(screen.getByTestId("scroll-hint")).toHaveTextContent("plugins.matrix.scrollHint");
    // U-T2 F2: the matrix is very tall, so the line sits ABOVE the table where it is seen at the start
    expect(screen.getByTestId("scroll-hint").compareDocumentPosition(region) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });
});

describe("IdsPanel", () => {
  it("shows one card per firewall with mode, rule sets, age, rule count and policies", () => {
    render(<IdsPanel fleet={idsFleet([ids()])} error={false} />);
    const card = screen.getByTestId("ids-card-fw-a");
    expect(within(card).getByText("plugins.ids.service.running")).toBeInTheDocument();
    expect(card).toHaveTextContent("plugins.ids.modeValue.ids pcap");
    expect(card).toHaveTextContent("plugins.ids.rulesetsValue 1|3");
    expect(card).toHaveTextContent("plugins.ids.updatedValue 2026-12-15 03:07|1");
    expect(card).toHaveTextContent((41233).toLocaleString());
    expect(card).toHaveTextContent("plugins.ids.policiesValue 2|2|1");
    expect(screen.getByTestId("ids-findings-none")).toBeInTheDocument();
  });

  it("shows IPS mode, a stopped service as a danger state and the pair findings", () => {
    const fs = idsFleet([ids({ mode: "ips", mode_name: "netmap", service: "stopped" }), ids({ host_id: "b", host_name: "fw-b", enabled: false, service: "disabled" })],
      [{ kind: "enabled_differs", cluster_name: "pair", host_ids: ["a", "b"], host_names: ["fw-a", "fw-b"] }]);
    render(<IdsPanel fleet={fs} error={false} />);
    expect(screen.getByTestId("ids-card-fw-a")).toHaveTextContent("plugins.ids.modeValue.ips netmap");
    expect(within(screen.getByTestId("ids-card-fw-b")).getByText("plugins.ids.service.disabled")).toBeInTheDocument();
    expect(screen.getByTestId("ids-findings-list")).toHaveTextContent("plugins.ids.finding.enabled_differs fw-a, fw-b|7");
  });

  it("shows 'right missing' in place of the part that was refused, and still the parts that were read", () => {
    const refused = ids({ sections: { service: "ok", settings: "ok", rulesets: "ok", policies: "ok", rules: "forbidden" }, rules_enabled: null, privilege: "page-services-ids" });
    render(<IdsPanel fleet={idsFleet([refused])} error={false} />);
    const card = screen.getByTestId("ids-card-fw-a");
    expect(within(card).getByText("plugins.read.forbidden")).toBeInTheDocument();
    expect(card).toHaveTextContent("plugins.ids.rulesetsValue 1|3");
  });

  it("a part that did not answer in time is said so with the cause, the empty values are not shown as zero (live 1.46 C, F-C4)", () => {
    const slow = ids({ partial: true, reasons: { settings: "timeout" }, sections: { service: "ok", settings: "unavailable", rulesets: "ok", policies: "ok", rules: "skipped" },
      enabled: null, mode: null, mode_name: "", interfaces: [], rules_enabled: null });
    render(<IdsPanel fleet={idsFleet([slow])} error={false} />);
    const note = screen.getByTestId("ids-partial-timeout-fw-a");
    expect(note).toHaveTextContent("plugins.ids.partialTimeout");
    expect(note).toHaveTextContent("plugins.ids.part.settings, plugins.ids.part.rules");
    expect(screen.queryByTestId("ids-partial-other-fw-a")).not.toBeInTheDocument();
  });

  it("a part that failed for another reason has its own note, a complete card has none", () => {
    const broken = ids({ partial: true, reasons: { policies: "http" }, sections: { service: "ok", settings: "ok", rulesets: "ok", policies: "unavailable", rules: "ok" } });
    render(<IdsPanel fleet={idsFleet([broken, ids({ host_id: "b", host_name: "fw-b" })])} error={false} />);
    expect(screen.getByTestId("ids-partial-other-fw-a")).toHaveTextContent("plugins.ids.partialOther plugins.ids.part.policies");
    expect(screen.queryByTestId("ids-partial-timeout-fw-a")).not.toBeInTheDocument();
    expect(screen.queryByTestId("ids-partial-other-fw-b")).not.toBeInTheDocument();
    expect(screen.queryByTestId("ids-partial-timeout-fw-b")).not.toBeInTheDocument();
  });

  it("a firewall that was refused everywhere shows the right as missing and the notice names it", () => {
    const refused = ids({ status: "forbidden", privilege: "page-services-ids", service: null, enabled: null, mode: null,
      sections: { service: "forbidden", settings: "forbidden", rulesets: "forbidden", policies: "forbidden", rules: "skipped" }, rulesets: [], rulesets_total: null, rulesets_enabled: null,
      rules_updated: null, rules_age_days: null, rules_enabled: null, policies_total: null, policies_enabled: null, policies_drop: null, interfaces: [] });
    render(<IdsPanel fleet={idsFleet([refused])} error={false} />);
    expect(screen.getByTestId("plugins-forbidden")).toHaveTextContent("fw-a|plugins.privilege.ids|page-services-ids");
    expect(within(screen.getByTestId("ids-card-fw-a")).getAllByText("plugins.read.forbidden").length).toBeGreaterThan(3);
  });
});

describe("PluginPairCard (cluster view)", () => {
  it("asks both reads for its cluster and shows the number of differences and the sentences", async () => {
    getPluginFleet.mockResolvedValue(fleet());
    getIdsFleet.mockResolvedValue(idsFleet([ids()], [{ kind: "mode_differs", cluster_name: "pair", host_ids: ["a", "b"], host_names: ["fw-a", "fw-b"] }]));
    render(<PluginPairCard clusterName="pair" />);
    const card = await screen.findByTestId("plugin-pair-card");
    expect(getPluginFleet).toHaveBeenCalledWith("pair");
    expect(getIdsFleet).toHaveBeenCalledWith("pair");
    expect(card).toHaveTextContent("plugins.pair.cardDifferences 2");
    expect(card).toHaveTextContent("plugins.pair.missing os-isc-dhcp|fw-a|fw-b");
    expect(card).toHaveTextContent("plugins.ids.finding.mode_differs fw-a, fw-b");
    expect(within(card).getByRole("link", { name: "plugins.pair.openPage" })).toHaveAttribute("href", "/plugins");
    expect(within(card).getByRole("link", { name: "plugins.pair.openIds" })).toHaveAttribute("href", "/ids");      // the IDS/IPS findings open IDS/IPS, not the plugin page
  });

  it("says so when the pair is the same and when the reading failed", async () => {
    getPluginFleet.mockResolvedValue(fleet({ findings: [] }));
    getIdsFleet.mockResolvedValue(idsFleet([ids()]));
    const { unmount } = render(<PluginPairCard clusterName="pair" />);
    expect(await screen.findByTestId("plugin-pair-card")).toHaveTextContent("plugins.pair.cardSame");
    unmount();
    getPluginFleet.mockRejectedValue(new Error("x"));
    render(<PluginPairCard clusterName="pair" />);
    expect(await screen.findByTestId("plugin-pair-failed")).toBeInTheDocument();
  });
});

describe("Plugins page", () => {
  it("loads the plugin inventory only, has the tabs Plugins and Jobs and no IDS tab, and reads again with fresh=1 from the button", async () => {
    getPluginFleet.mockResolvedValue(fleet());
    render(<PluginsPage />);
    expect(await screen.findByRole("table", { name: "plugins.matrix.title" })).toBeInTheDocument();
    expect(getPluginFleet).toHaveBeenCalledWith(undefined, false);
    expect(getIdsFleet).not.toHaveBeenCalled();                                   // the IDS state is read by /ids (RV37)
    expect(screen.getAllByRole("tab").map((t) => t.textContent)).toEqual(["plugins.tab.plugins", "plugins.tab.jobs"]);
    expect(screen.queryByRole("tab", { name: "plugins.tab.ids" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /plugins.refresh/ }));
    await waitFor(() => expect(getPluginFleet).toHaveBeenLastCalledWith(undefined, true));
    expect(getIdsFleet).not.toHaveBeenCalled();
  });

  it("sends the old link /plugins?tab=ids to /ids without showing or reading the plugin page (RV37)", async () => {
    window.history.replaceState(null, "", "/plugins?tab=ids");
    getPluginFleet.mockResolvedValue(fleet());
    const { container } = render(<PluginsPage />);
    await waitFor(() => expect(routerReplace).toHaveBeenCalledWith("/ids"));
    expect(routerReplace).toHaveBeenCalledTimes(1);
    expect(container).toBeEmptyDOMElement();
    expect(getPluginFleet).not.toHaveBeenCalled();
    expect(getIdsFleet).not.toHaveBeenCalled();
  });

  it("does not redirect the other links: /plugins and /plugins?tab=jobs stay on the page", async () => {
    getPluginFleet.mockResolvedValue(fleet());
    window.history.replaceState(null, "", "/plugins?tab=jobs");
    render(<PluginsPage />);
    await waitFor(() => expect(getPluginFleet).toHaveBeenCalled());
    expect(routerReplace).not.toHaveBeenCalled();
    expect(screen.getByRole("tab", { name: "plugins.tab.jobs" })).toHaveAttribute("aria-selected", "true");
  });

  it("says when the matrix was read, keeps the open tab in the address and reads the matrix again when the person comes back to it (U14, U19)", async () => {
    const f = fleet();
    f.hosts[0] = { ...f.hosts[0], fetched_at: "2026-12-20T10:05:00Z" };
    getPluginFleet.mockResolvedValue(f);
    getIdsFleet.mockResolvedValue(idsFleet([ids()]));
    render(<PluginsPage />);
    expect(await screen.findByTestId("plugins-last-read")).toHaveTextContent("plugins.lastRead");
    fireEvent.click(screen.getByRole("tab", { name: "plugins.tab.jobs" }));
    expect(window.location.search).toBe("?tab=jobs");
    const calls = getPluginFleet.mock.calls.length;
    fireEvent.click(screen.getByRole("tab", { name: "plugins.tab.plugins" }));
    expect(window.location.search).toBe("");
    await waitFor(() => expect(getPluginFleet.mock.calls.length).toBeGreaterThan(calls));
  });

  it("shows the error of the read", async () => {
    getPluginFleet.mockRejectedValue(new Error("x"));
    render(<PluginsPage />);
    expect(await screen.findByTestId("plugins-failed")).toBeInTheDocument();
  });
});

describe("helpers", () => {
  it("pluginTabFromQuery knows the tabs plugins and jobs only: the former tab ids falls back to the matrix (the page redirects it before)", () => {
    expect(pluginTabFromQuery("jobs")).toBe("jobs");
    expect(pluginTabFromQuery("ids")).toBe("plugins");
    expect(pluginTabFromQuery(null)).toBe("plugins");
    expect(pluginTabFromQuery("x")).toBe("plugins");
  });

  it("visiblePluginRows filters by flag and by name or comment, ignoring case", () => {
    const rows = fleet().plugins;
    expect(visiblePluginRows(rows, true, "").map((r) => r.name)).toEqual(["os-isc-dhcp"]);
    expect(visiblePluginRows(rows, false, "ACME").map((r) => r.name)).toEqual(["os-acme"]);
    expect(visiblePluginRows(rows, false, "isc-dhcp COMMENT").map((r) => r.name)).toEqual(["os-isc-dhcp"]);      // the comment is searched as well
    expect(visiblePluginRows(rows, false, "dhcp acme")).toEqual([]);
    expect(visiblePluginRows(rows, true, "acme")).toEqual([]);
  });

  it("missingIdsParts groups the missing parts by cause and counts the rule number along with a settings part that timed out", () => {
    const base = { partial: true, sections: { service: "ok", settings: "unavailable", rulesets: "ok", policies: "unavailable", rules: "skipped" } as IdsState["sections"],
      reasons: { settings: "timeout", policies: "http" } as IdsState["reasons"] };
    expect(missingIdsParts(base)).toEqual({ timeout: ["settings", "rules"], other: ["policies"] });
    expect(missingIdsParts({ ...base, partial: false })).toEqual({ timeout: [], other: [] });
    expect(missingIdsParts({ ...base, sections: { ...base.sections, settings: "forbidden", policies: "ok" } })).toEqual({ timeout: [], other: [] });
  });

  it("pairDifferenceCount counts differences, not unreadable nodes or per-firewall hints", () => {
    const p = fleet({ findings: [...fleet().findings, { cluster_name: "pair", kind: "unreadable", plugin: "", hosts: [] }] });
    const i = idsFleet([ids()], [{ kind: "rules_stale", cluster_name: "pair", host_ids: ["a"], host_names: ["fw-a"] }, { kind: "mode_differs", cluster_name: "pair", host_ids: ["a", "b"], host_names: ["fw-a", "fw-b"] }]);
    expect(pairDifferenceCount(p, i)).toBe(2);
    expect(pairDifferenceCount(null, null)).toBe(0);
  });
});
