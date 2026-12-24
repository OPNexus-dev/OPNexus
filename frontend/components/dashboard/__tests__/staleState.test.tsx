import { act, render, renderHook, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// RV15b M5: the dashboard heals a failed first load, reads the alarms and the firmware hints again, and never turns "could not read" into a 0.
const api = vi.hoisted(() => ({ dashboard: vi.fn(), me: vi.fn(), settings: vi.fn(), notificationProblems: vi.fn(), hostMaintenance: vi.fn() }));
vi.mock("@/lib/api", async (importOriginal) => ({ ...(await importOriginal<typeof import("@/lib/api")>()), api }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }) }));
vi.mock("@/lib/usePermissions", () => ({ usePermitted: () => true }));
const lang = vi.hoisted(() => ({ t: (k: string) => k, ts: (s: string) => s, locale: "en-GB", language: "en", errorMessage: (_e: unknown, key?: string) => key ?? "err" }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));

import { useDashboardSummary } from "../useDashboardSummary";
import { useWarnings } from "../useWarnings";
import { WarningsCard } from "../WarningsCard";
import { TILE_VIEWS } from "../cardViews";

const host = (id: string, status = "online") => ({ id, name: `fw-${id}`, status });
const summary = (hosts: unknown[]) => ({ hosts, recent_activity: [], pending_actions: [] });

beforeEach(() => {
  Object.values(api).forEach((m) => m.mockReset());
  vi.useFakeTimers();
});
afterEach(() => vi.useRealTimers());

const oneHost = [host("a")] as never;
const tick = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });

describe("useDashboardSummary", () => {
  it("heals a failed first load: the next refresh fills the tiles, the list of reachable firewalls and clears the error", async () => {
    api.dashboard.mockRejectedValueOnce(new Error("502")).mockResolvedValue(summary([host("a"), host("b", "offline")]));
    const { result } = renderHook(() => useDashboardSummary());
    await tick(10);
    expect(result.current.error).toBe("dashboard.loadFailed");
    expect(result.current.reachable).toBeNull();
    await tick(15_100);
    expect(result.current.error).toBeNull();
    expect(result.current.summary?.hosts).toHaveLength(2);
    expect(result.current.reachable?.map((h) => h.id)).toEqual(["a"]);
  });

  it("keeps the same list of reachable firewalls while the set does not change, and a new one when it does", async () => {
    api.dashboard.mockResolvedValueOnce(summary([host("a")])).mockResolvedValueOnce(summary([host("a")])).mockResolvedValue(summary([host("a"), host("b")]));
    const { result } = renderHook(() => useDashboardSummary());
    await tick(10);
    const first = result.current.reachable;
    await tick(15_100);
    expect(result.current.reachable).toBe(first);
    await tick(15_100);
    expect(result.current.reachable?.map((h) => h.id)).toEqual(["a", "b"]);
  });
});

describe("useWarnings", () => {
  it("reads the alarms again every 15 s and the firmware hints every 10 min", async () => {
    api.notificationProblems.mockResolvedValueOnce([]).mockResolvedValue([{ id: "p1", problem_type: "host_offline", context: { host_name: "fw-a" } }]);
    api.hostMaintenance.mockResolvedValue({ state: { firmware_status: "none" } });
    const reachable = [host("a")] as never;
    const { result } = renderHook(() => useWarnings(true, reachable));
    await tick(10);
    expect(api.notificationProblems).toHaveBeenCalledTimes(1);
    expect(api.hostMaintenance).toHaveBeenCalledTimes(1);
    await tick(15_100);
    expect(api.notificationProblems).toHaveBeenCalledTimes(2);
    expect(result.current.problems).toHaveLength(1);
    expect(api.hostMaintenance).toHaveBeenCalledTimes(1);
    await tick(10 * 60_000);
    expect(api.hostMaintenance.mock.calls.length).toBeGreaterThanOrEqual(2);
  });

  it("says unknown (not an empty list) when the alarms cannot be read, and recovers with the next read", async () => {
    api.notificationProblems.mockRejectedValueOnce(new Error("502")).mockResolvedValue([]);
    api.hostMaintenance.mockResolvedValue({ state: { firmware_status: "none" } });
    const { result } = renderHook(() => useWarnings(true, oneHost));
    await tick(10);
    expect(result.current.problems).toBeNull();
    expect(result.current.problemsFailed).toBe(true);
    await tick(15_100);
    expect(result.current.problemsFailed).toBe(false);
    expect(result.current.problems).toEqual([]);
  });

  it("keeps the list that is shown when a later read fails", async () => {
    api.notificationProblems.mockResolvedValueOnce([{ id: "p1", problem_type: "host_offline", context: { host_name: "fw-a" } }]).mockRejectedValue(new Error("502"));
    api.hostMaintenance.mockResolvedValue({ state: { firmware_status: "none" } });
    const { result } = renderHook(() => useWarnings(true, oneHost));
    await tick(10);
    await tick(15_100);
    expect(result.current.problems).toHaveLength(1);
    expect(result.current.problemsFailed).toBe(false);
  });
});

describe("the warnings tile and card", () => {
  const data = (over: Record<string, unknown>) => ({ problems: null, firmware: null, problemsFailed: false, refresh: () => {}, ...over });
  const tile = (warnings: unknown) => { const Tile = TILE_VIEWS["warnings"]; return render(<Tile summary={null} warnings={warnings as never} cardShown={() => false} />); };
  it("the tile shows a dash, not 0, while the alarms are unknown or still loading, and the number when they are there", () => {
    const first = tile(data({ problems: null, firmware: [], problemsFailed: true }));
    expect(first.container.querySelector("strong")).toHaveTextContent("–");
    first.unmount();
    const second = tile(data({ problems: null, firmware: null }));
    expect(second.container.querySelector("strong")).toHaveTextContent("–");
    second.unmount();
    const third = tile(data({ problems: [], firmware: [] }));
    expect(third.container.querySelector("strong")).toHaveTextContent("0");
  });

  it("the card says the alarms are unknown instead of 'no warnings'", () => {
    render(<WarningsCard warnings={data({ problems: null, firmware: [], problemsFailed: true }) as never} />);
    expect(screen.getByTestId("warnings-unknown")).toHaveTextContent("dashboard.warningsUnknown");
    expect(screen.queryByText("dashboard.noWarnings")).toBeNull();
  });
});
