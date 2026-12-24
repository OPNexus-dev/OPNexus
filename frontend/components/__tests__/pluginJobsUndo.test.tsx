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


import { JobsPanel } from "@/components/plugins/JobsPanel";
import { undoJobOf } from "@/lib/plugins";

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
  setViewport(1440);
  Object.values(api).forEach((fn) => fn.mockReset());
  approval.on = false;
  approval.asked = 0;
  held.missing = null;
});

const finished = (over: Partial<PluginJob> = {}) => job({ status: "done", items: [{ ...job().items[0], status: "done" }], ...over });
const draftOf = (undoOf: string, over: Partial<PluginJob> = {}) => job({ id: "j2", status: "draft", undo_of: undoOf, action: "remove", kind: "plugin_remove", ...over });

describe("plugin job undo (RV15b M14)", () => {
  it("undoJobOf finds the job that takes another back, unless it was cancelled", () => {
    expect(undoJobOf({ id: "j1" }, [draftOf("j1")])?.id).toBe("j2");
    expect(undoJobOf({ id: "j1" }, [draftOf("j1", { status: "cancelled" })])).toBeNull();
    expect(undoJobOf({ id: "j1" }, [draftOf("zzz")])).toBeNull();
  });

  it("'Undo' is locked as soon as a draft that takes the job back exists, and the draft has 'Check and start'", async () => {
    api.listPluginJobs.mockResolvedValue({ jobs: [draftOf("j1"), finished()] });
    render(<JobsPanel highlightJobId="j1" />);
    await screen.findByTestId("plugin-job-j1");
    expect(screen.getByText("plugins.jobs.undo").closest("button")).toBeDisabled();
    expect(screen.getByText("plugins.jobs.undo").closest("button")).toHaveAttribute("title", "plugins.jobs.undoExists");
    expect(within(screen.getByTestId("plugin-job-j2")).getByTestId("plugin-job-check-start")).toBeEnabled();
  });

  it("'Undo' stays possible when no such job exists, or when it was cancelled", async () => {
    api.listPluginJobs.mockResolvedValue({ jobs: [draftOf("j1", { status: "cancelled" }), finished()] });
    render(<JobsPanel />);
    await screen.findByTestId("plugin-job-j1");
    expect(screen.getByText("plugins.jobs.undo").closest("button")).toBeEnabled();
  });

  it("the draft is checked and started from its card: the preview, the ticks, then one start call with the token of that preview", async () => {
    api.listPluginJobs.mockResolvedValue({ jobs: [draftOf("j1")] });
    api.getPluginJobPreview.mockResolvedValue(preview({ risks: [{ code: "plugin_remove_stops_services", params: {} }], acknowledge: ["plugin_remove_stops_services"] }));
    api.startPluginJob.mockResolvedValue(job({ id: "j2", status: "running" }));
    render(<JobsPanel />);
    fireEvent.click(await screen.findByTestId("plugin-job-check-start"));
    const go = await screen.findByTestId("plugin-job-start-go");
    expect(go).toBeDisabled();                                        // the risk is not ticked yet
    fireEvent.click(screen.getByTestId("plugin-job-ack-plugin_remove_stops_services"));
    expect(go).toBeEnabled();
    fireEvent.click(go);
    await waitFor(() => expect(api.startPluginJob).toHaveBeenCalledWith("j2", { preview_token: TOKEN, acknowledged_risks: ["plugin_remove_stops_services"] }));
    await waitFor(() => expect(screen.queryByTestId("plugin-job-start")).toBeNull());
  });

  it("shows a changed preview again instead of starting it unseen", async () => {
    api.listPluginJobs.mockResolvedValue({ jobs: [draftOf("j1")] });
    api.getPluginJobPreview.mockResolvedValueOnce(preview()).mockResolvedValue(preview({ token: "x".repeat(64) }));
    render(<JobsPanel />);
    fireEvent.click(await screen.findByTestId("plugin-job-check-start"));
    fireEvent.click(await screen.findByTestId("plugin-job-start-go"));
    await screen.findByText("plugins.jobs.changed");
    expect(api.startPluginJob).not.toHaveBeenCalled();
  });
});
