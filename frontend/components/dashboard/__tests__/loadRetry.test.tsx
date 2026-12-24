import { act, render, renderHook, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// RV19 F-D1: a dashboard that could not be loaded says so in words (never the browser's "Failed to fetch") and has a "Try again" like the policy page.
const api = vi.hoisted(() => ({ dashboard: vi.fn(), me: vi.fn(), settings: vi.fn() }));
vi.mock("@/lib/api", async (importOriginal) => ({ ...(await importOriginal<typeof import("@/lib/api")>()), api }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), usePathname: () => "/dashboard" }));
const lang = vi.hoisted(() => ({ t: (k: string) => k, ts: (s: string) => s, locale: "en-GB", language: "en", errorMessage: (_e: unknown, key?: string) => key ?? "err" }));
vi.mock("@/components/LanguageProvider", async (importOriginal) => ({ ...(await importOriginal<typeof import("@/components/LanguageProvider")>()), useLanguage: () => lang }));

import { useDashboardSummary } from "../useDashboardSummary";

beforeEach(() => Object.values(api).forEach((m) => m.mockReset()));

describe("the dashboard after a failed load", () => {
  it("retry() asks again at once and clears the error when the answer comes", async () => {
    api.dashboard.mockRejectedValueOnce(new TypeError("Failed to fetch")).mockResolvedValue({ hosts: [{ id: "a", name: "fw-a", status: "online" }], recent_activity: [], pending_actions: [] });
    const { result } = renderHook(() => useDashboardSummary());
    await act(async () => {});
    expect(result.current.error).toBe("dashboard.loadFailed");
    expect(api.dashboard).toHaveBeenCalledTimes(1);
    act(() => result.current.retry());
    expect(result.current.error).toBeNull();
    await act(async () => {});
    expect(api.dashboard).toHaveBeenCalledTimes(2);
    expect(result.current.summary?.hosts).toHaveLength(1);
    expect(result.current.error).toBeNull();
  });
});

describe("errorMessage for a request that never got an answer", () => {
  it("is checked against the real provider", async () => {
    const actual = await vi.importActual<typeof import("@/components/LanguageProvider")>("@/components/LanguageProvider");
    let message = "";
    api.me.mockResolvedValue({ authenticated: false });
    function Probe() {
      const { errorMessage } = actual.useLanguage();
      message = [errorMessage(new TypeError("Failed to fetch")), errorMessage(new TypeError("Load failed")), errorMessage(new TypeError("NetworkError when attempting to fetch resource.")), errorMessage(new Error("Something else"))].join("|");
      return <p>{message}</p>;
    }
    render(<actual.LanguageProvider><Probe /></actual.LanguageProvider>);
    const parts = message.split("|");
    expect(parts[0]).toBe("OPNexus could not be reached. Check the connection and try again.");
    expect(parts[1]).toBe(parts[0]);
    expect(parts[2]).toBe(parts[0]);
    expect(parts[3]).toBe("Something else");                       // any other error keeps its own text
    expect(screen.getByText(/OPNexus could not be reached/)).toBeInTheDocument();
  });
});
