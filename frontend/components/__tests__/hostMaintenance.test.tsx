import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", setLanguage: () => {}, errorMessage: (_e: unknown, key?: string) => key ?? "err",
}));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
const api = vi.hoisted(() => ({
  hostMaintenance: vi.fn(), listScheduledMaintenance: vi.fn(), previewMaintenance: vi.fn(), acknowledgeMaintenance: vi.fn(),
  executeMaintenance: vi.fn(), previewCarpSwitch: vi.fn(),
}));
vi.mock("@/lib/api", async (original) => ({ ...(await original<typeof import("@/lib/api")>()), api }));

import { ApiError, type Host } from "@/lib/api";
import { HostMaintenance } from "@/components/HostMaintenance";

const host = { id: "h1", name: "fw-a", enabled: true, cluster_name: null, carp_status: null } as unknown as Host;
const NOTICE = { code: "partner_without_dhcp", params: { service: "kea", partners: "fw-b" } };
const state = (extra: Record<string, unknown> = {}) => ({
  host_name: "fw-a", base_url: "https://fw-a.test", version: "26.7.10", running: "ready", firmware_status: "none", firmware_message: "", last_check: null,
  reboot_required: false, backup: null, carp_status: null, cluster_name: null, peers: [],
  actions: { reboot: [], update: [], major_update: [], firmware_rollback: [] }, notices: [], ...extra,
});
const read = (s: unknown, operations: unknown[] = []) => ({ state: s, error: null, operations });
const operation = { id: "o1", host_id: "h1", action: "reboot", status: "submitted", created_at: new Date().toISOString(), expires_at: new Date().toISOString(), actor: "admin", message: "" };
const upstream = () => new ApiError(502, "x", "UPSTREAM_REQUEST_FAILED");

async function open() {
  render(<HostMaintenance host={host} />);
  fireEvent.click(screen.getByRole("button", { name: "maint.open" }));
}

describe("HostMaintenance: advice and retry", () => {
  beforeEach(() => { Object.values(api).forEach((f) => f.mockReset()); api.listScheduledMaintenance.mockResolvedValue([]); });

  it("shows the DHCP advice in the panel", async () => {
    api.hostMaintenance.mockResolvedValue(read(state({ notices: [NOTICE] })));
    await open();
    await screen.findByText(/maint.notice.partner_without_dhcp/);
  });

  it("writes the translated word, not null, when the installed version could not be read", async () => {
    api.hostMaintenance.mockResolvedValue(read(state({ version: null })));
    await open();
    const installed = await screen.findByText("maint.unknown");
    expect(installed.tagName).toBe("STRONG");
    expect(screen.queryByText("unbekannt")).toBeNull();
  });

  it("shows no advice when the state carries none", async () => {
    api.hostMaintenance.mockResolvedValue(read(state()));
    await open();
    await screen.findByText("maint.checkUpdates");
    expect(screen.queryByText(/maint.notice/)).toBeNull();
  });

  it("repeats a preview that failed once with 502 and shows the advice in the preview window", async () => {
    api.hostMaintenance.mockResolvedValue(read(state()));
    api.previewMaintenance.mockRejectedValueOnce(upstream()).mockResolvedValueOnce({
      preview_id: "p", expires_at: new Date(Date.now() + 300000).toISOString(), action: "reboot", state: state({ notices: [NOTICE] }),
    });
    await open();
    fireEvent.click(await screen.findByRole("button", { name: "maint.previewReboot" }));
    fireEvent.click(await screen.findByRole("button", { name: "maint.retry" }));
    await screen.findByText(/maint.notice.partner_without_dhcp/);
    expect(api.previewMaintenance).toHaveBeenCalledTimes(2);
  });

  it("repeats the confirmation of a finished action after one 502", async () => {
    api.hostMaintenance.mockResolvedValue(read(state(), [operation]));
    api.acknowledgeMaintenance.mockRejectedValueOnce(upstream()).mockResolvedValueOnce({ ...operation, status: "acknowledged" });
    await open();
    fireEvent.click(await screen.findByRole("button", { name: "maint.confirmFinish" }));
    fireEvent.change(await screen.findByLabelText("maint.finishHostnameAria"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: "maint.saveFinish" }));
    const retry = await screen.findByRole("button", { name: "maint.retry" });
    fireEvent.click(retry);
    await waitFor(() => expect(api.acknowledgeMaintenance).toHaveBeenCalledTimes(2));
  });

  it("offers no retry when the confirmation was refused for a reason", async () => {
    api.hostMaintenance.mockResolvedValue(read(state(), [operation]));
    api.acknowledgeMaintenance.mockRejectedValueOnce(new ApiError(409, "x", "ROLLENWECHSEL_NOCH_NICHT_BESTAETIGT"));
    await open();
    fireEvent.click(await screen.findByRole("button", { name: "maint.confirmFinish" }));
    fireEvent.change(await screen.findByLabelText("maint.finishHostnameAria"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: "maint.saveFinish" }));
    expect((await screen.findAllByText("maint.finishFailed")).length).toBeGreaterThan(0);
    expect(screen.queryByRole("button", { name: "maint.retry" })).toBeNull();
  });
});

describe("HostMaintenance: the header follows the CARP role (RV3-B3)", () => {
  beforeEach(() => { Object.values(api).forEach((f) => f.mockReset()); api.listScheduledMaintenance.mockResolvedValue([]); });
  const clustered = { ...host, cluster_name: "pair", carp_status: "MASTER" } as unknown as Host;

  it("asks the page to read the host again when the maintenance state reports another role than the host the page holds", async () => {
    api.hostMaintenance.mockResolvedValue(read(state({ cluster_name: "pair", carp_status: "BACKUP", carp_maintenance_mode: true })));
    const onHostChanged = vi.fn();
    render(<HostMaintenance host={clustered} onHostChanged={onHostChanged} />);
    fireEvent.click(screen.getByRole("button", { name: "maint.open" }));
    await waitFor(() => expect(onHostChanged).toHaveBeenCalledTimes(1));
  });

  it("does not ask while both agree", async () => {
    api.hostMaintenance.mockResolvedValue(read(state({ cluster_name: "pair", carp_status: "MASTER" })));
    const onHostChanged = vi.fn();
    render(<HostMaintenance host={clustered} onHostChanged={onHostChanged} />);
    fireEvent.click(screen.getByRole("button", { name: "maint.open" }));
    await screen.findByText("maint.checkUpdates");
    expect(onHostChanged).not.toHaveBeenCalled();
  });
});
