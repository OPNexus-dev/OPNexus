import { act, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// RV15a H4 and M7: the job lists and the live rule order keep polling after a failed read, and the probation banner reads the order again.
const m = vi.hoisted(() => ({
  listRollouts: vi.fn(), listPluginJobs: vi.fn(), listIdsRollouts: vi.fn(), listHosts: vi.fn(), getRuleOrder: vi.fn(),
  confirmRollout: vi.fn(), revertRollout: vi.fn(), cancelRollout: vi.fn(), undoRollout: vi.fn(), startRollout: vi.fn(), resumeRollout: vi.fn(),
}));
vi.mock("@/lib/api", async (importOriginal) => ({ ...(await importOriginal<typeof import("@/lib/api")>()), api: new Proxy({}, { get: (_t, name: string) => (...a: unknown[]) => (m as Record<string, (...x: unknown[]) => unknown>)[name]?.(...a) ?? Promise.resolve([]) }) }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams(), usePathname: () => "/" }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => true, useHolds: () => true, usePermissions: () => ({ loaded: true, known: true, permissions: new Set<string>(), readOnly: false }) }));
vi.mock("@/components/ui/PermissionLock", () => ({ useMissingPermission: () => null, PermissionLock: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => async () => true }));
vi.mock("@/components/ApprovalRequestDialog", () => ({
  useApproval: () => ({ requires: () => false, guard: async (run: () => Promise<unknown>) => ({ pending: false, value: await run() }) }),
}));
// one stable object: a fresh errorMessage on every render would make the effects that depend on it run again and again
const lang = vi.hoisted(() => ({
  language: "en", locale: "en-GB", setLanguage: () => {},
  t: (key: string, params?: Record<string, string | number>) => (params ? `${key} ${Object.values(params).join("|")}` : key),
  ts: (s: string) => s,
  errorMessage: (e: unknown, fallback = "common.requestFailed") => (e as { code?: string } | null)?.code ?? fallback,
}));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));

import { SettingRolloutsPanel } from "@/components/settings/SettingRolloutsPanel";
import { JobsPanel } from "@/components/plugins/JobsPanel";
import { LiveRulesDrift } from "@/components/LiveRulesDrift";
import IdsRolloutsPage from "@/app/ids/rollouts/page";

beforeEach(() => { Object.values(m).forEach((fn) => fn.mockReset()); vi.useFakeTimers({ shouldAdvanceTime: true }); });
afterEach(() => vi.useRealTimers());
const tick = async (ms: number) => { await act(async () => { await vi.advanceTimersByTimeAsync(ms); }); };

const settingJob = (status: string) => ({
  id: "j1", kind: "tunable", key: "net.inet.ip.redirect", mode: "apply", desired: { tunable: "x", value: "0" }, source: {}, undo_of: null, skipped_unchanged: [], skipped_changed: [], status, end_reason: null,
  pause_reason: null, pause_detail: null, current_wave: 0, wave_count: 1, options: { confirm_minutes: 10 }, created_by: "a", created_at: "2026-12-22T08:00:00Z", started_by: "a", started_at: "2026-12-22T08:00:01Z",
  finished_at: null, confirm_deadline: "2099-01-01T00:00:00Z", counts: {}, items: [], boot_tunable: false,
});
const pluginJob = (status: string) => ({
  id: "p1", kind: "plugin_install", plugin: "os-acme", action: "install", status, pause_reason: null, current_wave: 0, wave_count: 1, options: {}, created_by: "a", created_at: "2026-12-22T08:00:00Z",
  started_by: "a", started_at: "2026-12-22T08:00:01Z", finished_at: null, confirm_deadline: null, counts: {}, items: [], undo_of: null,
});

describe("H4: the job lists keep polling after ONE failed read", () => {
  it("settings roll-outs: running, then a 502, then awaiting confirmation: the list follows and the confirm button appears", async () => {
    m.listRollouts.mockResolvedValueOnce({ jobs: [settingJob("running")] }).mockRejectedValueOnce(new Error("502")).mockResolvedValue({ jobs: [settingJob("awaiting_confirm")] });
    render(<SettingRolloutsPanel />);
    await tick(100);
    for (let i = 0; i < 3; i++) await tick(5100);
    expect(m.listRollouts.mock.calls.length).toBeGreaterThanOrEqual(3);
    expect(await screen.findByRole("button", { name: "settingRollout.confirm" })).toBeInTheDocument();
  });

  it("plugin jobs: the same", async () => {
    m.listPluginJobs.mockResolvedValueOnce({ jobs: [pluginJob("running")] }).mockRejectedValueOnce(new Error("502")).mockResolvedValue({ jobs: [pluginJob("succeeded")] });
    render(<JobsPanel />);
    await tick(100);
    for (let i = 0; i < 3; i++) await tick(5100);
    expect(m.listPluginJobs.mock.calls.length).toBeGreaterThanOrEqual(3);
  });

  it("IDS roll-outs: the same, and a first read that failed is tried again", async () => {
    m.listIdsRollouts.mockRejectedValueOnce(new Error("502")).mockResolvedValue({ jobs: [] });
    render(<IdsRolloutsPage />);
    await tick(100);
    expect(m.listIdsRollouts).toHaveBeenCalledTimes(1);
    await tick(5100);
    expect(m.listIdsRollouts).toHaveBeenCalledTimes(2);
  });
});

describe("M7: the live rule order banner reads the order again while a probation is open", () => {
  const order = (open: unknown[]) => ({ host_id: "h1", rows: [], open });
  it("after the probation ran out the banner is gone with the next read (the server put the rule back)", async () => {
    const soon = new Date(Date.now() + 2000).toISOString();
    m.listHosts.mockResolvedValue([{ id: "h1", name: "fw-a", enabled: true, cluster_name: null }]);
    m.getRuleOrder.mockResolvedValueOnce(order([{ id: "o1", host_id: "h1", host_name: "fw-a", status: "pending", revert_deadline: soon, description: "Rule" }])).mockResolvedValue(order([]));
    render(<LiveRulesDrift />);
    await tick(200);
    expect(await screen.findByText("rules.order.pendingTitle")).toBeInTheDocument();
    await tick(6000);
    expect(m.getRuleOrder.mock.calls.length).toBeGreaterThanOrEqual(2);
    expect(screen.queryByText("rules.order.pendingTitle")).toBeNull();
  });
});
