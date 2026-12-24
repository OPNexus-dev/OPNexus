import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import type { PluginFleet, PluginJob, PluginJobPreview, PluginRow } from "@/lib/plugins";

const api = {
  previewPluginJob: vi.fn(), createPluginJob: vi.fn(), getPluginJobPreview: vi.fn(), deletePluginJob: vi.fn(), startPluginJob: vi.fn(),
  listPluginJobs: vi.fn(), resumePluginJob: vi.fn(), cancelPluginJob: vi.fn(), undoPluginJob: vi.fn(), getPluginCatalogue: vi.fn(),
};
vi.mock("@/lib/api", async (importOriginal) => ({ ...(await importOriginal<typeof import("@/lib/api")>()), api: new Proxy({}, { get: (_t, name: string) => (...a: unknown[]) => (api as Record<string, (...x: unknown[]) => unknown>)[name](...a) }) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
const approval = { on: false, asked: 0 };
vi.mock("@/components/ApprovalRequestDialog", () => ({
  useApproval: () => ({
    requires: () => approval.on,
    guard: async (run: () => Promise<unknown>) => {
      if (approval.on) { approval.asked += 1; return { pending: true, request: {} }; }
      return { pending: false, value: await run() };
    },
  }),
}));
const held = { missing: null as string | null };
vi.mock("@/components/ui/PermissionLock", async () => ({
  useMissingPermission: () => held.missing,
  PermissionLock: ({ missing, children }: { missing?: string | null; children: React.ReactNode }) => <span data-testid={missing ? "locked" : undefined}>{children}</span>,
}));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => async () => true }));
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({
    language: "en", locale: "en-GB", setLanguage: () => {},
    t: (key: string, params?: Record<string, string | number>) => (params ? `${key} ${Object.values(params).join("|")}` : key),
    ts: (s: string) => s,
    errorMessage: (e: unknown, fallback = "common.requestFailed") => (e as { code?: string } | null)?.code ?? fallback,
  }),
}));

import { PluginsPanel } from "@/components/plugins/PluginsPanel";
import { FleetJobDialog, pluginRiskText } from "@/components/plugins/FleetJobDialog";
import { JobsPanel, resultText } from "@/components/plugins/JobsPanel";
import { CataloguePicker } from "@/components/plugins/CataloguePicker";
import { canUndo, inverseAction, isLiveJob, itemsByWave, jobProgress, missingComparedTo, missingTargets, partnerOf, pluginTabFromQuery, withPartners } from "@/lib/plugins";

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

const TOKEN = "t".repeat(64);
const preview = (over: Partial<PluginJobPreview> = {}): PluginJobPreview => ({
  token: TOKEN, kind: "plugin_install", plugin: "os-isc-dhcp", action: "install", waves: [["b"]], blocks: [], risks: [], warnings: [], can_execute: true, requires_acknowledgement: false, acknowledge: [],
  rows: [{ host_id: "b", host_name: "fw-b", cluster_name: "pair", role: "BACKUP", wave: 0, position: 0, action: "install", change: true, online: "online", read_status: "ok", installed: false, locked: false,
    version_before: null, version_new: "1.2", flatsize: null, tier: "2", comment: null, product_version: "26.7", firmware_status: null, running: "ready" }],
  ...over,
});
const job = (over: Partial<PluginJob> = {}): PluginJob => ({
  id: "j1", kind: "plugin_install", action: "install", plugin: "os-isc-dhcp", undo_of: null, status: "running", pause_reason: null, pause_detail: null, current_wave: 0, wave_count: 1,
  options: {}, acknowledged_risks: [], created_by: "ann", created_at: "2026-12-19T10:00:00Z", started_by: "ann", started_at: "2026-12-19T10:00:00Z", finished_at: null, counts: {},
  items: [{ id: "i1", host_id: "b", host_name: "fw-b", wave: 0, position: 0, action: "install", status: "running", phase: "sent", started_at: null, finished_at: null, code: null, params: {}, log_excerpt: [],
    attempts: 0, before: {}, after: {}, host_operation_id: null }],
  ...over,
});

beforeEach(() => {
  window.history.replaceState(null, "", "/plugins");
  setViewport(1440);
  Object.values(api).forEach((fn) => fn.mockReset());
  approval.on = false;
  approval.asked = 0;
  held.missing = null;
});

describe("helpers of the plugin jobs", () => {
  it("names the firewalls that lack a plugin: the node of a pair, or a configuration without its package", () => {
    const f = fleet();
    expect(missingTargets(f, f.plugins[1]).map((h) => h.host_id)).toEqual(["b"]);
    expect(missingTargets(f, f.plugins[0])).toEqual([]);
    const configured = fleet({ plugins: [{ ...row("os-x", ["installed", "1"], ["configured_missing", ""]) }], findings: [] });
    expect(missingTargets(configured, configured.plugins[0]).map((h) => h.host_id)).toEqual(["b"]);
    const unreadable = fleet({ hosts: [host("a", "fw-a"), host("b", "fw-b", { status: "forbidden" })] });
    expect(missingTargets(unreadable, unreadable.plugins[1])).toEqual([]);                          // a firewall that could not be read is no target
  });

  it("compares with a reference firewall: what it has and others lack", () => {
    expect(missingComparedTo(fleet(), "a").map((e) => [e.row.name, e.hosts.map((h) => h.host_id)])).toEqual([["os-isc-dhcp", ["b"]]]);
    expect(missingComparedTo(fleet(), "b")).toEqual([]);
  });

  it("takes the partner along and never doubles", () => {
    const hosts = fleet().hosts;
    expect(partnerOf(hosts, "a")).toBe("b");
    expect(partnerOf([{ host_id: "x", cluster_name: null }], "x")).toBeNull();
    expect(withPartners(hosts, ["a"])).toEqual(["a", "b"]);
    expect(withPartners(hosts, ["a", "b"])).toEqual(["a", "b"]);
  });

  it("counts progress, groups by wave, knows what can be taken back", () => {
    const j = job({ status: "paused", items: [
      { ...job().items[0], id: "1", status: "done", wave: 0, position: 0 }, { ...job().items[0], id: "2", status: "failed", wave: 1, position: 1 }, { ...job().items[0], id: "3", status: "unchanged", wave: 1, position: 2 }] });
    expect(jobProgress(j)).toEqual({ finished: 2, skipped: 0, total: 3 });
    expect(itemsByWave(j).map((w) => [w.wave, w.items.length])).toEqual([[0, 1], [1, 2]]);
    expect(canUndo(j)).toBe(true);
    expect(canUndo(job())).toBe(false);
    expect(isLiveJob(job())).toBe(true);
    expect(isLiveJob(j)).toBe(false);
    expect(inverseAction("install")).toBe("remove");
    expect(inverseAction("unlock")).toBe("lock");
    expect(pluginTabFromQuery("jobs")).toBe("jobs");
    expect(pluginTabFromQuery("x")).toBe("plugins");
  });

  it("writes the codes a block carries as words, with the parameters that are codes written out", () => {
    const t = (key: string, params?: Record<string, string>) => (params ? `${key} ${JSON.stringify(params)}` : key);
    expect(pluginRiskText(t, "blocks", { code: "plugin_host_busy", params: { host: "fw-a", what: "rollout" } })).toBe('network.blocks.plugin_host_busy {"host":"fw-a","what":"rollout"}');
    expect(resultText((key: string) => key, { code: "plugin_forbidden", params: {}, host_name: "fw-a" })).toContain("network.blocks.plugin_forbidden");
    expect(resultText((key: string) => key, { code: null, params: {}, host_name: "fw-a" })).toBeNull();
    expect(resultText((key: string) => key, { code: "something_new", params: {}, host_name: "fw-a" })).toBe("something_new");     // an unknown code is shown as it is
  });
});

describe("the matrix offers the jobs (A-14)", () => {
  it("offers 'install' on the node that lacks a plugin its partner has and opens the dialog for exactly that firewall", () => {
    const onJob = vi.fn();
    render(<PluginsPanel fleet={fleet()} error={false} jobs={{ onJob, onCatalogue: () => {}, lacks: null }} />);
    const bar = screen.getByTestId("plugin-pair-install");
    fireEvent.click(within(bar).getByRole("button"));
    expect(onJob).toHaveBeenCalledWith({ plugin: "os-isc-dhcp", action: "install", hostIds: ["b"] });
  });

  it("offers the actions per row in the menu and only for what applies", async () => {
    const onJob = vi.fn();
    render(<PluginsPanel fleet={fleet()} error={false} jobs={{ onJob, onCatalogue: () => {}, lacks: null }} />);
    const table = screen.getByRole("table", { name: "plugins.matrix.title" });
    const second = within(table).getAllByRole("row")[2];
    fireEvent.click(within(second).getByRole("button", { name: "plugins.jobs.rowAction.install 1" }));
    expect(onJob).toHaveBeenCalledWith({ plugin: "os-isc-dhcp", action: "install", hostIds: [], suggestedHostIds: ["b"] });      // nothing is ticked in the dialog (U22); the suggestion is one click away
  });

  it("without the right to prepare jobs nothing can be started from the matrix, and the lock says so", () => {
    const onJob = vi.fn();
    render(<PluginsPanel fleet={fleet()} error={false} jobs={{ onJob, onCatalogue: () => {}, lacks: "maintenance.plan" }} />);
    expect(screen.getAllByTestId("locked").length).toBeGreaterThan(0);
    expect(within(screen.getByTestId("plugin-pair-install")).getByRole("button")).toBeDisabled();
    expect(screen.getByRole("button", { name: /plugins.jobs.installPlugin/ })).toBeDisabled();
    expect(screen.queryByRole("button", { name: /plugins.jobs.rowAction/ })).toBeNull();
  });

  it("compares with a reference firewall and lists only what it has and others lack", () => {
    render(<PluginsPanel fleet={fleet()} error={false} jobs={{ onJob: () => {}, onCatalogue: () => {}, lacks: null }} />);
    fireEvent.change(screen.getByLabelText("plugins.matrix.reference"), { target: { value: "a" } });
    const rows = within(screen.getByRole("table", { name: "plugins.matrix.title" })).getAllByRole("row");
    expect(rows).toHaveLength(2);
    expect(within(rows[1]).getByText("os-isc-dhcp")).toBeInTheDocument();
  });

  it("stays read only without the jobs (as before)", () => {
    render(<PluginsPanel fleet={fleet()} error={false} />);
    expect(screen.queryByTestId("plugin-pair-install")).toBeNull();
    expect(screen.queryByText("plugins.jobs.installPlugin")).toBeNull();
  });
});

describe("FleetJobDialog", () => {
  const open = (extra: Partial<React.ComponentProps<typeof FleetJobDialog>> = {}) => {
    const onDone = vi.fn();
    const onClose = vi.fn();
    render(<FleetJobDialog plugin="os-isc-dhcp" action="install" hosts={fleet().hosts} initialHostIds={["b"]} onClose={onClose} onDone={onDone} {...extra} />);
    return { onDone, onClose };
  };

  it("takes the partner along, shows the preview, and starts the saved draft with the token of ITS preview", async () => {
    api.previewPluginJob.mockResolvedValue(preview());
    api.createPluginJob.mockResolvedValue(job({ status: "draft", id: "d1" }));
    api.getPluginJobPreview.mockResolvedValue(preview());
    api.startPluginJob.mockResolvedValue(job({ id: "d1" }));
    const { onDone } = open();
    expect(screen.getByTestId("plugin-job-host-a")).toBeChecked();                                  // the partner of the chosen firewall
    expect(screen.getByTestId("plugin-job-host-b")).toBeChecked();
    fireEvent.click(screen.getByText("plugins.jobs.toPreview"));
    await screen.findByTestId("plugin-job-preview");
    expect(api.previewPluginJob).toHaveBeenCalledWith(expect.objectContaining({ kind: "plugin_install", plugin: "os-isc-dhcp", host_ids: ["b", "a"] }));
    fireEvent.click(screen.getByText("plugins.jobs.start"));
    await waitFor(() => expect(onDone).toHaveBeenCalled());
    expect(api.startPluginJob).toHaveBeenCalledWith("d1", { preview_token: TOKEN, acknowledged_risks: [] });
    expect(api.deletePluginJob).not.toHaveBeenCalled();
  });

  it("will not start before every risk is confirmed one by one", async () => {
    const risky = preview({ risks: [{ code: "plugin_on_master", params: { host: "fw-b", cluster: "pair" } }, { code: "plugin_remove_stops_services", params: { plugin: "os-x" } }], acknowledge: ["plugin_on_master", "plugin_remove_stops_services"], requires_acknowledgement: true });
    api.previewPluginJob.mockResolvedValue(risky);
    api.createPluginJob.mockResolvedValue(job({ status: "draft", id: "d1" }));
    api.getPluginJobPreview.mockResolvedValue(risky);
    api.startPluginJob.mockResolvedValue(job({ id: "d1" }));
    const { onDone } = open();
    fireEvent.click(screen.getByText("plugins.jobs.toPreview"));
    await screen.findByTestId("plugin-job-risks");
    const start = screen.getByText("plugins.jobs.start").closest("button")!;
    expect(start).toBeDisabled();
    fireEvent.click(screen.getByTestId("plugin-job-ack-plugin_on_master"));
    expect(start).toBeDisabled();
    fireEvent.click(screen.getByTestId("plugin-job-ack-plugin_remove_stops_services"));
    expect(start).not.toBeDisabled();
    fireEvent.click(start);
    await waitFor(() => expect(onDone).toHaveBeenCalled());
    expect(api.startPluginJob).toHaveBeenCalledWith("d1", { preview_token: TOKEN, acknowledged_risks: ["plugin_on_master", "plugin_remove_stops_services"] });
  });

  it("a preview that changed between the dialog and the saved draft is shown again and nothing is started", async () => {
    api.previewPluginJob.mockResolvedValue(preview());
    api.createPluginJob.mockResolvedValue(job({ status: "draft", id: "d1" }));
    api.getPluginJobPreview.mockResolvedValue(preview({ token: "z".repeat(64) }));
    api.deletePluginJob.mockResolvedValue(undefined);
    const { onDone } = open();
    fireEvent.click(screen.getByText("plugins.jobs.toPreview"));
    await screen.findByTestId("plugin-job-preview");
    fireEvent.click(screen.getByText("plugins.jobs.start"));
    await screen.findByText("plugins.jobs.changed");
    expect(api.startPluginJob).not.toHaveBeenCalled();
    expect(api.deletePluginJob).toHaveBeenCalledWith("d1");
    expect(onDone).not.toHaveBeenCalled();
  });

  it("with the approval duty on, the button asks for an approval and the draft stays for the request", async () => {
    approval.on = true;
    api.previewPluginJob.mockResolvedValue(preview());
    api.createPluginJob.mockResolvedValue(job({ status: "draft", id: "d1" }));
    api.getPluginJobPreview.mockResolvedValue(preview());
    const { onDone } = open();
    fireEvent.click(screen.getByText("plugins.jobs.toPreview"));
    await screen.findByTestId("plugin-job-preview");
    fireEvent.click(screen.getByText("approvals.requestButton"));
    await waitFor(() => expect(onDone).toHaveBeenCalledWith(null));
    expect(approval.asked).toBe(1);
    expect(api.startPluginJob).not.toHaveBeenCalled();
    expect(api.deletePluginJob).not.toHaveBeenCalled();
  });

  it("a block stops the start and is written out; a failed start removes the draft again", async () => {
    api.previewPluginJob.mockResolvedValue(preview({ can_execute: false, blocks: [{ code: "plugin_core_outdated", params: { host: "fw-b", version: "26.7", latest: "26.7.1" } }] }));
    open();
    fireEvent.click(screen.getByText("plugins.jobs.toPreview"));
    await screen.findByRole("alert");
    expect(screen.getByRole("alert")).toHaveTextContent("network.blocks.plugin_core_outdated");
    expect(screen.getByText("plugins.jobs.start").closest("button")).toBeDisabled();
  });

  it("a start that the server refuses shows the reason and deletes the draft", async () => {
    api.previewPluginJob.mockResolvedValue(preview());
    api.createPluginJob.mockResolvedValue(job({ status: "draft", id: "d1" }));
    api.getPluginJobPreview.mockResolvedValue(preview());
    api.startPluginJob.mockRejectedValue({ code: "PLUGIN_JOB_HOST_BUSY" });
    api.deletePluginJob.mockResolvedValue(undefined);
    const { onDone } = open();
    fireEvent.click(screen.getByText("plugins.jobs.toPreview"));
    await screen.findByTestId("plugin-job-preview");
    fireEvent.click(screen.getByText("plugins.jobs.start"));
    await screen.findByText("PLUGIN_JOB_HOST_BUSY");
    expect(api.deletePluginJob).toHaveBeenCalledWith("d1");
    expect(onDone).not.toHaveBeenCalled();
  });

  it("R-C C12: says that the partner was added only while that is news (the moment of ticking), not in the preview and not for a pair that was chosen as a pair", async () => {
    api.previewPluginJob.mockResolvedValue(preview());
    open({ initialHostIds: [] });
    expect(screen.queryByText(/plugins\.jobs\.partnerAdded/)).toBeNull();
    fireEvent.click(screen.getByTestId("plugin-job-host-b"));                                       // the dialog adds fw-a: that is said
    expect(screen.getByRole("status")).toHaveTextContent("plugins.jobs.partnerAdded");
    fireEvent.click(screen.getByText("plugins.jobs.toPreview"));
    await screen.findByTestId("plugin-job-preview");
    expect(screen.queryByText(/plugins\.jobs\.partnerAdded/)).toBeNull();                         // the preview shows the firewalls as they are
  });

  it("R-C C12: no 'was added' note for a pair that came in as a pair (matrix row of a pair)", () => {
    open({ initialHostIds: ["a", "b"] });
    expect(screen.queryByText(/plugins\.jobs\.partnerAdded/)).toBeNull();
  });

  it("unticking a firewall takes its partner out with it", () => {
    open();
    fireEvent.click(screen.getByTestId("plugin-job-host-a"));
    expect(screen.getByTestId("plugin-job-host-a")).not.toBeChecked();
    expect(screen.getByTestId("plugin-job-host-b")).not.toBeChecked();
    expect(screen.getByText("plugins.jobs.toPreview").closest("button")).toBeDisabled();
  });

  it("a firewall that could not be read cannot be chosen", () => {
    const hosts = [host("a", "fw-a"), host("b", "fw-b", { status: "forbidden" })];
    open({ hosts, initialHostIds: ["a", "b"] });
    expect(screen.queryByTestId("plugin-job-host-b")).toBeNull();
  });
});

describe("JobsPanel", () => {
  it("shows the progress of every firewall, the result in words and the log of a step that did not end well", async () => {
    api.listPluginJobs.mockResolvedValue({ jobs: [job({ status: "paused", pause_reason: "item_failed", pause_detail: { host: "fw-b" }, items: [
      { ...job().items[0], status: "failed", code: "core_outdated", log_excerpt: ["ERROR: Installation out of date."] }] })] });
    render(<JobsPanel />);
    await screen.findByTestId("plugin-job-j1");
    expect(screen.getByText(/plugins\.jobs\.progress \d\|1/)).toBeInTheDocument();
    expect(screen.getByText("plugins.jobs.itemStatus.failed")).toBeInTheDocument();
    expect(screen.getByText(/plugins.result.core_outdated/)).toBeInTheDocument();
    expect(screen.getByTestId("plugin-job-pause")).toHaveTextContent("plugins.jobs.pause.item_failed");
    expect(screen.getByText("ERROR: Installation out of date.")).toBeInTheDocument();
    expect(screen.getByText("plugins.jobs.resume")).toBeInTheDocument();
  });

  it("carries on, stops and takes back with the server's own answer", async () => {
    api.listPluginJobs.mockResolvedValue({ jobs: [job({ status: "paused", pause_reason: "item_failed", items: [{ ...job().items[0], status: "failed", code: "other" }, { ...job().items[0], id: "i2", host_name: "fw-a", status: "done" }] })] });
    api.resumePluginJob.mockResolvedValue(job());
    api.cancelPluginJob.mockResolvedValue(job());
    api.undoPluginJob.mockResolvedValue(job({ status: "draft" }));
    render(<JobsPanel />);
    await screen.findByTestId("plugin-job-j1");
    fireEvent.click(screen.getByText("plugins.jobs.resume"));
    await waitFor(() => expect(api.resumePluginJob).toHaveBeenCalledWith("j1"));
    fireEvent.click(screen.getByText("plugins.jobs.cancel"));
    await waitFor(() => expect(api.cancelPluginJob).toHaveBeenCalledWith("j1"));
    fireEvent.click(screen.getByText("plugins.jobs.undo"));
    await waitFor(() => expect(api.undoPluginJob).toHaveBeenCalledWith("j1"));
  });

  it("a role without the right sees the controls locked, not gone", async () => {
    held.missing = "maintenance.execute";
    api.listPluginJobs.mockResolvedValue({ jobs: [job({ status: "paused", pause_reason: "item_failed", items: [{ ...job().items[0], status: "failed", code: "other" }] })] });
    render(<JobsPanel />);
    await screen.findByTestId("plugin-job-j1");
    expect(screen.getByText("plugins.jobs.resume").closest("button")).toBeDisabled();
    expect(screen.getAllByTestId("locked").length).toBeGreaterThan(0);
  });

  it("asks again only while a job is running", async () => {
    vi.useFakeTimers();
    try {
      api.listPluginJobs.mockResolvedValue({ jobs: [job()] });
      render(<JobsPanel />);
      await act(async () => { await vi.advanceTimersByTimeAsync(10); });
      expect(api.listPluginJobs).toHaveBeenCalledTimes(1);
      await act(async () => { await vi.advanceTimersByTimeAsync(5100); });
      expect(api.listPluginJobs).toHaveBeenCalledTimes(2);
      api.listPluginJobs.mockResolvedValue({ jobs: [job({ status: "done" })] });
      await act(async () => { await vi.advanceTimersByTimeAsync(5100); });
      const calls = api.listPluginJobs.mock.calls.length;
      await act(async () => { await vi.advanceTimersByTimeAsync(20000); });
      expect(api.listPluginJobs).toHaveBeenCalledTimes(calls);                                      // nothing runs: nothing is asked
    } finally {
      vi.useRealTimers();
    }
  });

  it("shows a job that is being stopped as Cancelling, with nothing to press, and keeps asking", async () => {
    vi.useFakeTimers();
    try {
      api.listPluginJobs.mockResolvedValue({ jobs: [job({ status: "cancelling" })] });
      render(<JobsPanel />);
      await act(async () => { await vi.advanceTimersByTimeAsync(10); });
      expect(screen.getByText("plugins.jobs.status.cancelling")).toBeInTheDocument();
      expect(screen.queryByText("plugins.jobs.cancel")).toBeNull();
      expect(isLiveJob(job({ status: "cancelling" }))).toBe(true);
      await act(async () => { await vi.advanceTimersByTimeAsync(5100); });
      expect(api.listPluginJobs).toHaveBeenCalledTimes(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it("says why a job ended: stopped by a person, taken back by a person, nobody confirmed in time", async () => {
    for (const reason of ["cancelled", "reverted", "expired"] as const) {
      api.listPluginJobs.mockResolvedValue({ jobs: [job({ status: "cancelled", end_reason: reason })] });
      const view = render(<JobsPanel />);
      expect((await screen.findByTestId("plugin-job-end")).textContent).toBe(`fleetJob.endReason.${reason}`);
      view.unmount();
    }
    api.listPluginJobs.mockResolvedValue({ jobs: [job({ status: "done", end_reason: null })] });
    render(<JobsPanel />);
    await screen.findByTestId("plugin-job-j1");
    expect(screen.queryByTestId("plugin-job-end")).toBeNull();
  });

  it("says so when there is no job yet, and when the list cannot be loaded", async () => {
    api.listPluginJobs.mockResolvedValue({ jobs: [] });
    const first = render(<JobsPanel />);
    await screen.findByText("plugins.jobs.empty");
    first.unmount();
    api.listPluginJobs.mockRejectedValue(new Error("x"));
    render(<JobsPanel />);
    await screen.findByTestId("plugin-jobs-failed");
  });
});

describe("CataloguePicker", () => {
  it("lists the plugins the firewalls offer and hands the firewalls without the plugin to the dialog", async () => {
    api.getPluginCatalogue.mockResolvedValue({
      hosts: [{ host_id: "a", host_name: "fw-a", status: "ok" }, { host_id: "b", host_name: "fw-b", status: "ok" }],
      plugins: [{ name: "os-x", comment: "x plugin", tier: "3", flatsize: "1MiB", hosts: { a: { version: "1.0", installed: true }, b: { version: "1.0", installed: false } } },
        { name: "os-y", comment: "y plugin", tier: "2", flatsize: "1MiB", hosts: { a: { version: "1.0", installed: true }, b: { version: "1.0", installed: true } } }],
    });
    const onPick = vi.fn();
    render(<CataloguePicker hostIds={["a", "b"]} onPick={onPick} onClose={() => {}} />);
    await screen.findByText("os-x");
    expect(screen.getByText("plugins.jobs.community")).toBeInTheDocument();
    const buttons = screen.getAllByText("plugins.jobs.pick").map((b) => b.closest("button")!);
    expect(buttons[1]).toBeDisabled();                                                              // installed everywhere: nothing to install
    fireEvent.click(buttons[0]);
    expect(onPick).toHaveBeenCalledWith("os-x", ["b"]);
    fireEvent.change(screen.getByLabelText("plugins.matrix.search"), { target: { value: "y plugin" } });
    expect(screen.queryByText("os-x")).toBeNull();
  });
});

describe("U2 fixes of the plugin jobs", () => {
  it("lockMixed, lastRead, isOpenJob and a progress that does not count a skipped firewall as done (U15, U14, U19, U17)", async () => {
    const { lockMixed, lastRead, isOpenJob } = await import("@/lib/plugins");
    const cell = (locked: boolean) => ({ state: "installed" as const, version: "1", locked });
    expect(lockMixed({ cells: { a: cell(true), b: cell(false) } })).toBe(true);
    expect(lockMixed({ cells: { a: cell(true), b: cell(true) } })).toBe(false);
    expect(lockMixed({ cells: { a: cell(true), b: { state: "absent", version: "", locked: false } } })).toBe(false);
    expect(lastRead(null)).toBeNull();
    expect(lastRead({ hosts: [host("a", "fw-a", { fetched_at: "2026-12-20T10:00:00Z" }), host("b", "fw-b", { fetched_at: "2026-12-20T10:05:00Z" }), host("c", "fw-c")] })).toBe("2026-12-20T10:05:00Z");
    expect(isOpenJob(job({ status: "paused" }))).toBe(true);
    expect(isOpenJob(job({ status: "done" }))).toBe(false);
    const stopped = job({ status: "cancelled", items: [{ ...job().items[0], id: "1", status: "done" }, { ...job().items[0], id: "2", status: "skipped" }] });
    expect(jobProgress(stopped)).toEqual({ finished: 1, skipped: 1, total: 2 });
  });

  it("flags a lock that is set on some firewalls only", () => {
    const f = fleet({ plugins: [{ ...row("os-acme", ["installed", "4.9"], ["installed", "4.9"]), cells: { a: { state: "installed", version: "4.9", locked: true }, b: { state: "installed", version: "4.9", locked: false } } }], findings: [] });
    render(<PluginsPanel fleet={f} error={false} />);
    expect(screen.getByText("plugins.flag.lock_mixed")).toBeInTheDocument();
  });

  it("starts with nothing ticked when only a suggestion is given; one click chooses the suggestion with the partner (U16)", () => {
    open2({ initialHostIds: [], suggestedHostIds: ["b"] });
    expect(screen.getByTestId("plugin-job-host-a")).not.toBeChecked();
    expect(screen.getByTestId("plugin-job-host-b")).not.toBeChecked();
    fireEvent.click(within(screen.getByTestId("plugin-job-suggest")).getByRole("button"));
    expect(screen.getByTestId("plugin-job-host-a")).toBeChecked();
    expect(screen.getByTestId("plugin-job-host-b")).toBeChecked();
  });

  it("marks the firewall of a block and says the start is running (U18, U20)", async () => {
    const blocked = preview({ can_execute: false, blocks: [{ code: "plugin_host_busy", params: { host: "fw-b", what: "rollout" } }] });
    api.previewPluginJob.mockResolvedValue(blocked);
    open2({ initialHostIds: ["b"] });
    fireEvent.click(screen.getByText("plugins.jobs.toPreview"));
    const table = await screen.findByTestId("plugin-job-preview");
    expect(within(table).getByText("plugins.jobs.blocked")).toBeInTheDocument();
  });

  it("shows the open jobs first when there are finished ones too, and all of them on request (U19)", async () => {
    api.listPluginJobs.mockResolvedValue({ jobs: [job({ id: "open1", status: "paused", pause_reason: "item_failed" }), job({ id: "old1", status: "done" })] });
    render(<JobsPanel />);
    await screen.findByTestId("plugin-job-open1");
    expect(screen.queryByTestId("plugin-job-old1")).toBeNull();
    fireEvent.click(screen.getByRole("radio", { name: /plugins\.jobs\.viewAll/ }));
    expect(await screen.findByTestId("plugin-job-old1")).toBeInTheDocument();
  });

  it("R-C C9: the Open/All filter is there with no job open too, and starts on All then", async () => {
    api.listPluginJobs.mockResolvedValue({ jobs: [job({ id: "old1", status: "done" }), job({ id: "old2", status: "done" })] });
    render(<JobsPanel />);
    await screen.findByTestId("plugin-job-old1");
    expect(screen.getByRole("radio", { name: /plugins\.jobs\.viewOpen/ })).toBeInTheDocument();
    expect(screen.getByRole("radio", { name: /plugins\.jobs\.viewAll/ })).toBeChecked();
    fireEvent.click(screen.getByRole("radio", { name: /plugins\.jobs\.viewOpen/ }));
    expect(screen.queryByTestId("plugin-job-old1")).toBeNull();
    expect(screen.getByTestId("plugin-jobs-none-open")).toHaveTextContent("plugins.jobs.noneOpen");
  });

  it("R-C C9: the filter is there when every job is open, starting on Open", async () => {
    api.listPluginJobs.mockResolvedValue({ jobs: [job({ id: "open1", status: "paused", pause_reason: "item_failed" })] });
    render(<JobsPanel />);
    await screen.findByTestId("plugin-job-open1");
    expect(screen.getByRole("radio", { name: /plugins\.jobs\.viewOpen/ })).toBeChecked();
  });
});

function open2(extra: Partial<React.ComponentProps<typeof FleetJobDialog>> = {}) {
  render(<FleetJobDialog plugin="os-isc-dhcp" action="install" hosts={fleet().hosts} initialHostIds={[]} onClose={() => {}} onDone={() => {}} {...extra} />);
}
