import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", setLanguage: () => {}, errorMessage: (_e: unknown, key?: string) => key ?? "err",
}));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/RolloutStatusBanner", () => ({ RolloutStatusBanner: () => null }));
vi.mock("next/link", () => ({ default: ({ children, href }: { children: React.ReactNode; href: string }) => <a href={href}>{children}</a> }));
const api = vi.hoisted(() => ({
  listHosts: vi.fn(), hostMaintenance: vi.fn(), me: vi.fn(), checkHostUpdates: vi.fn(), hostUpdateProgress: vi.fn(), firmwareLatestRuns: vi.fn(),
}));
vi.mock("@/lib/api", async (original) => ({ ...(await original<typeof import("@/lib/api")>()), api }));

import UpdatesPage from "@/app/updates/page";
import { automaticCheckDue, AUTO_CHECK_MIN_AGE_MS } from "@/lib/updateCheck";

const host = (id: string) => ({ id, name: `fw-${id}`, enabled: true, base_url: `https://${id}.test`, cluster_name: null, carp_status: null });
const state = (extra: Record<string, unknown> = {}) => ({
  host_name: "fw", base_url: "https://fw.test", version: "26.7.10", running: "ready", firmware_status: "none", firmware_message: "", last_check: null,
  reboot_required: false, backup: null, backup_fresh: true, peers: [], packages: {}, upgrade_sets: {}, actions: { reboot: [], update: [], major_update: [] }, notices: [], ...extra,
});
const ago = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString();

describe("automaticCheckDue (RV19 F-U1)", () => {
  const read = (check: unknown, extra: Record<string, unknown> = {}, operations: unknown[] = []) => ({ state: state(extra), error: null, operations, check }) as never;
  it("asks a firewall that was never asked, and one whose last check is older than 30 minutes", () => {
    expect(automaticCheckDue(read({ requested_at: null, busy: null }))).toBe(true);
    expect(automaticCheckDue(read({ requested_at: ago(45), busy: null }, { last_check: ago(90) }))).toBe(true);
    expect(AUTO_CHECK_MIN_AGE_MS).toBe(30 * 60 * 1000);
  });
  it("leaves out a firewall that OPNexus asked, or that checked itself, within the last 30 minutes", () => {
    expect(automaticCheckDue(read({ requested_at: ago(5), busy: null }))).toBe(false);
    expect(automaticCheckDue(read({ requested_at: null, busy: null }, { last_check: ago(10) }))).toBe(false);
  });
  it("never asks a firewall that is busy, whatever it is busy with, or one with an open operation", () => {
    expect(automaticCheckDue(read({ requested_at: null, busy: "check" }, { running: "busy" }))).toBe(false);
    expect(automaticCheckDue(read({ requested_at: null, busy: "stale_check" }, { running: "busy" }))).toBe(false);
    expect(automaticCheckDue(read({ requested_at: null, busy: null }, {}, [{ status: "submitted" }]))).toBe(false);
    expect(automaticCheckDue({ state: null, error: "x", operations: [] } as never)).toBe(false);
  });
  it("an unreadable time of the firewall does not hold it back", () => {
    expect(automaticCheckDue(read({ requested_at: null, busy: null }, { last_check: "Tue Dec 22 10:00:00 CET 2026 garbage" }))).toBe(true);
  });
});

describe("Update Center: the automatic check on page load", () => {
  beforeEach(() => {
    Object.values(api).forEach((f) => f.mockReset());
    api.me.mockResolvedValue({ role: "admin" });
    api.checkHostUpdates.mockResolvedValue({ status: "ok" });
    api.hostUpdateProgress.mockResolvedValue({ status: "done", log: "" });
    api.firmwareLatestRuns.mockResolvedValue([]);
  });

  it("asks only the firewalls that are due, with automatic=true, and none that is busy or was asked a short while ago", async () => {
    api.listHosts.mockResolvedValue([host("a"), host("b"), host("c"), host("d")]);
    const reads: Record<string, unknown> = {
      a: { state: state(), error: null, operations: [], check: { requested_at: null, busy: null } },                       // due
      b: { state: state({ running: "busy" }), error: null, operations: [], check: { requested_at: null, busy: "stale_check" } },   // hung check
      c: { state: state(), error: null, operations: [], check: { requested_at: ago(3), busy: null } },                     // asked 3 minutes ago
      d: { state: state({ last_check: ago(2) }), error: null, operations: [], check: { requested_at: null, busy: null } },  // checked itself 2 minutes ago
    };
    api.hostMaintenance.mockImplementation(async (id: string) => reads[id]);
    render(<UpdatesPage />);
    await waitFor(() => expect(api.checkHostUpdates).toHaveBeenCalledTimes(1), { timeout: 4000 });
    expect(api.checkHostUpdates).toHaveBeenCalledWith("a", true);
    await screen.findByText("fw-a");
  });

  it("starts no request at all when nothing is due", async () => {
    api.listHosts.mockResolvedValue([host("a")]);
    api.hostMaintenance.mockResolvedValue({ state: state(), error: null, operations: [], check: { requested_at: ago(1), busy: null } });
    render(<UpdatesPage />);
    await screen.findByText("fw-a");
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(api.checkHostUpdates).not.toHaveBeenCalled();
  });

  it("the button 'Check again' still asks every ready firewall, whenever it was asked before", async () => {
    api.listHosts.mockResolvedValue([host("a")]);
    api.me.mockResolvedValue({ role: "read_only" });
    api.hostMaintenance.mockResolvedValue({ state: state(), error: null, operations: [], check: { requested_at: ago(1), busy: null } });
    render(<UpdatesPage />);
    const button = await screen.findByRole("button", { name: /updates.checkAgain/ });
    expect(api.checkHostUpdates).not.toHaveBeenCalled();
    fireEvent.click(button);
    await waitFor(() => expect(api.checkHostUpdates).toHaveBeenCalledWith("a", false));
  });

  it("RV21a U6: a card shown from the last known read says so, and a card from a fresh read does not", async () => {
    api.listHosts.mockResolvedValue([host("a"), host("b")]);
    const fresh = { error: null, operations: [], check: { requested_at: ago(1), busy: null } };
    api.hostMaintenance.mockImplementation(async (id: string) => (id === "a"
      ? { ...fresh, state: state({ firmware_read_at: ago(4), last_check: ago(30) }) }
      : { ...fresh, state: state({ firmware_read_at: null }) }));
    render(<UpdatesPage />);
    await screen.findByText("fw-a");
    await screen.findByText("fw-b");
    await waitFor(() => expect(screen.getAllByText(/updates\.readStale/)).toHaveLength(1));
  });
  it("RV23: a card with nothing ever read says 'not read yet' instead of 0 package changes and a dash; a card with values keeps them", async () => {
    api.listHosts.mockResolvedValue([host("a"), host("b")]);
    const fresh = { error: null, operations: [], check: { requested_at: ago(1), busy: null } };
    api.hostMaintenance.mockImplementation(async (id: string) => (id === "a"
      ? { ...fresh, state: state({ version: null, last_check: null, firmware_status: "unknown", firmware_read_at: ago(1) }) }
      : { ...fresh, state: state({ last_check: ago(30), firmware_status: "update", packages: { curl: { name: "curl" } } }) }));
    render(<UpdatesPage />);
    await screen.findByText("fw-a");
    await screen.findByText("fw-b");
    await waitFor(() => expect(screen.getAllByText(/updates\.packageChangesUnknown/)).toHaveLength(1));
    // RV25: installed is "not read yet" too (version unknown), and the grey "from the last successful read" note is only on the card that has values
    // RV27: and the badge of that card says it as well instead of a green "Up to date" (installed, available, badge)
    expect(screen.getAllByText("updates.notReadYet")).toHaveLength(3);
    expect(screen.queryByText("updates.fw.current")).toBeNull();
    expect(screen.queryAllByText(/updates\.readStale/)).toHaveLength(0);
    expect(screen.getAllByText(/updates\.packageChanges \{"count":1\}/)).toHaveLength(1);
  });
});
