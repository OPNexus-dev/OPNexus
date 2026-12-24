import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// RV15b M6 + N7: the open maintenance panel reads again after a backup was made on the page, the blue "job submitted" note goes when no job is open any more,
// and "Check for updates" waits for the end of its job and reads the status then.
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", setLanguage: () => {}, errorMessage: (_e: unknown, key?: string) => key ?? "err",
}));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
const api = vi.hoisted(() => ({
  hostMaintenance: vi.fn(), listScheduledMaintenance: vi.fn(), previewMaintenance: vi.fn(), executeMaintenance: vi.fn(), checkHostUpdates: vi.fn(), hostUpdateProgress: vi.fn(),
}));
vi.mock("@/lib/api", async (original) => ({ ...(await original<typeof import("@/lib/api")>()), api }));

import type { Host } from "@/lib/api";
import { HostMaintenance } from "@/components/HostMaintenance";

const host = { id: "h1", name: "fw-a", enabled: true, cluster_name: null, carp_status: null } as unknown as Host;
const BACKUP_REASON = "Ein lokales Konfigurationsbackup ist erforderlich.";
const state = (update: string[] = []) => ({
  host_name: "fw-a", base_url: "https://fw-a.test", version: "26.7.10", running: "ready", firmware_status: "none", firmware_message: "", last_check: null,
  reboot_required: false, backup: null, carp_status: null, cluster_name: null, peers: [], actions: { reboot: [], update, major_update: [], firmware_rollback: [] }, notices: [],
});
const read = (s: unknown, operations: unknown[] = []) => ({ state: s, error: null, operations });
const operation = { id: "o1", host_id: "h1", action: "update", status: "submitted", created_at: new Date().toISOString(), expires_at: new Date().toISOString(), actor: "admin", message: "" };

beforeEach(() => { Object.values(api).forEach((f) => f.mockReset()); api.listScheduledMaintenance.mockResolvedValue([]); });
afterEach(() => vi.useRealTimers());

describe("HostMaintenance stays current (RV15b)", () => {
  it("reads the status again when the page changes reloadKey (a backup was made): the update is no longer blocked", async () => {
    api.hostMaintenance.mockResolvedValueOnce(read(state([BACKUP_REASON]))).mockResolvedValue(read(state()));
    const { rerender } = render(<HostMaintenance host={host} reloadKey={0} />);
    fireEvent.click(screen.getByRole("button", { name: "maint.open" }));
    const update = await screen.findByRole("button", { name: "maint.previewUpdate" });
    expect(update).toBeDisabled();
    rerender(<HostMaintenance host={host} reloadKey={1} />);
    await waitFor(() => expect(api.hostMaintenance).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.getByRole("button", { name: "maint.previewUpdate" })).toBeEnabled());
  });

  it("drops 'job submitted' once the status shows no open job", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    api.hostMaintenance.mockResolvedValueOnce(read(state()));
    api.previewMaintenance.mockResolvedValue({ preview_id: "p", expires_at: new Date(Date.now() + 300000).toISOString(), action: "update", state: state() });
    api.executeMaintenance.mockResolvedValue({ ...operation, message: "" });
    render(<HostMaintenance host={host} />);
    fireEvent.click(screen.getByRole("button", { name: "maint.open" }));
    fireEvent.click(await screen.findByRole("button", { name: "maint.previewUpdate" }));
    fireEvent.change(await screen.findByLabelText("maint.confirmHostnameAria"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("checkbox"));
    api.hostMaintenance.mockResolvedValueOnce(read(state(), [operation]));                         // right after the hand-over the job is open
    fireEvent.click(screen.getByRole("button", { name: /maint.executeNow/ }));
    expect(await screen.findByText("maint.jobSubmitted")).toBeInTheDocument();
    api.hostMaintenance.mockResolvedValue(read(state(), [{ ...operation, status: "acknowledged" }]));   // later: finished
    await act(async () => { await vi.advanceTimersByTimeAsync(15_500); });
    await waitFor(() => expect(screen.queryByText("maint.jobSubmitted")).toBeNull());
  });

  it("'Check for updates' waits for its job and reads the status after it, then drops the note", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    api.hostMaintenance.mockResolvedValue(read(state()));
    api.checkHostUpdates.mockResolvedValue({});
    api.hostUpdateProgress.mockResolvedValueOnce({ status: "running" }).mockResolvedValue({ status: "done" });
    render(<HostMaintenance host={host} />);
    fireEvent.click(screen.getByRole("button", { name: "maint.open" }));
    fireEvent.click(await screen.findByRole("button", { name: "maint.checkUpdates" }));
    expect(await screen.findByText("maint.checkRequested")).toBeInTheDocument();
    expect(api.hostMaintenance).toHaveBeenCalledTimes(1);               // not yet: the job is still running
    await act(async () => { await vi.advanceTimersByTimeAsync(2100); });
    expect(api.hostMaintenance).toHaveBeenCalledTimes(1);
    await act(async () => { await vi.advanceTimersByTimeAsync(2100); });
    await waitFor(() => expect(api.hostMaintenance).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.queryByText("maint.checkRequested")).toBeNull());
    expect(screen.getByRole("button", { name: "maint.checkUpdates" })).toBeEnabled();
  });
});
