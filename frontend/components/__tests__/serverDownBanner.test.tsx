import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// 1.48 A2: "OPNexus is not answering" with the time of the last answer; nothing reloads by itself.
let health: () => Promise<{ status: string; db?: string }>;
vi.mock("@/lib/api", () => ({ api: { health: () => health() } }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => ({ locale: "en-GB", t: (key: string, params?: { time?: string }) => (params?.time ? `${key} ${params.time}` : key) }) }));

import { SERVER_PING_MS, ServerDownBanner } from "@/components/ServerDownBanner";
import { serverAnswered, serverSilent } from "@/lib/serverState";

const later = async (ms: number) => { await act(async () => { await vi.advanceTimersByTimeAsync(ms); }); };

beforeEach(() => { vi.useFakeTimers(); health = () => Promise.reject(new TypeError("Failed to fetch")); serverAnswered(); });
afterEach(() => { vi.useRealTimers(); });

describe("ServerDownBanner", () => {
  it("stays quiet while the server answers", () => {
    render(<ServerDownBanner onReload={() => {}} />);
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("says so, asks again on its own and waits for the person before it reloads", async () => {
    const reload = vi.fn();
    render(<ServerDownBanner onReload={reload} />);
    await act(async () => { serverSilent(); });
    expect(screen.getByRole("status")).toHaveTextContent(/serverDown\.down serverDown\.asOf \d\d:\d\d/);
    await act(async () => { fireEvent.click(screen.getByRole("button", { name: "common.authRetry" })); });
    expect(reload).not.toHaveBeenCalled();
    health = () => Promise.resolve({ status: "ok", db: "down" });      // the database is still away
    await later(SERVER_PING_MS);
    expect(screen.getByRole("status")).toHaveTextContent("serverDown.down");
    health = () => Promise.resolve({ status: "ok", db: "ok" });
    await later(SERVER_PING_MS);
    expect(screen.getByRole("status")).toHaveTextContent("serverDown.back");
    expect(reload).not.toHaveBeenCalled();
    await act(async () => { fireEvent.click(screen.getByRole("button", { name: "serverDown.reload" })); });
    expect(reload).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole("status")).toBeNull();
  });
});
