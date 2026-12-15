import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", setLanguage: () => {}, errorMessage: (_e: unknown, key?: string) => key ?? "err",
}));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
const api = vi.hoisted(() => ({ previewCarpSwitch: vi.fn(), executeCarpSwitch: vi.fn() }));
vi.mock("@/lib/api", async (original) => ({ ...(await original<typeof import("@/lib/api")>()), api }));

import { ApiError, type Host, type MaintenanceState } from "@/lib/api";
import { CarpSwitchControl } from "@/components/CarpSwitchControl";

const host = { id: "h1", name: "fw-a", cluster_name: "ha", carp_status: "MASTER" } as unknown as Host;
const state = { carp_status: "MASTER", carp_maintenance_mode: false, peers: [] } as unknown as MaintenanceState;
const plan = (notices: unknown[] = []) => ({
  preview_id: "p1", expires_at: new Date(Date.now() + 300000).toISOString(), action: "carp_enter",
  state: { peers: [{ id: "h1", name: "fw-a", carp_status: "MASTER", status: "online" }, { id: "h2", name: "fw-b", carp_status: "BACKUP", status: "online" }], notices, auto_revert_window: null },
});
const upstream = () => new ApiError(502, "x", "UPSTREAM_REQUEST_FAILED");

async function openPreviewAndRun(onChanged = vi.fn()) {
  render(<CarpSwitchControl host={host} state={state} onChanged={onChanged} />);
  fireEvent.click(screen.getByRole("button", { name: /carp.switchToPartner/ }));
  await screen.findByLabelText("carp.confirmHostnameAria");
  fireEvent.change(screen.getByLabelText("carp.confirmHostnameAria"), { target: { value: "fw-a" } });
  fireEvent.click(screen.getByRole("checkbox"));
  fireEvent.click(screen.getByRole("button", { name: /carp.executeEnter/ }));
  return onChanged;
}

describe("CarpSwitchControl: retry, notice and result", () => {
  beforeEach(() => { api.previewCarpSwitch.mockReset(); api.executeCarpSwitch.mockReset(); });

  it("offers 'try again' for a preview that failed once with 502, and the second try opens the preview", async () => {
    api.previewCarpSwitch.mockRejectedValueOnce(upstream()).mockResolvedValueOnce(plan());
    render(<CarpSwitchControl host={host} state={state} onChanged={vi.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: /carp.switchToPartner/ }));
    const retry = await screen.findByRole("button", { name: "maint.retry" });
    fireEvent.click(retry);
    await screen.findByLabelText("carp.confirmHostnameAria");
    expect(api.previewCarpSwitch).toHaveBeenCalledTimes(2);
    expect(screen.queryByRole("button", { name: "maint.retry" })).toBeNull();
  });

  it("offers no retry for another failure of the preview", async () => {
    api.previewCarpSwitch.mockRejectedValueOnce(new ApiError(409, "x", "ACTION_NOT_ALLOWED"));
    render(<CarpSwitchControl host={host} state={state} onChanged={vi.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: /carp.switchToPartner/ }));
    await screen.findByText("carp.previewFailed");
    expect(screen.queryByRole("button", { name: "maint.retry" })).toBeNull();
  });

  it("never offers a retry for the run itself, not even after a 502 (the toggle must not be replayed)", async () => {
    api.previewCarpSwitch.mockResolvedValueOnce(plan());
    api.executeCarpSwitch.mockRejectedValueOnce(upstream());
    const onChanged = await openPreviewAndRun();
    await screen.findByText("carp.outcomeUnclear");
    expect(screen.queryByRole("button", { name: "maint.retry" })).toBeNull();
    expect(api.executeCarpSwitch).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(onChanged).toHaveBeenCalled());
  });

  it("shows the DHCP advice in the preview and says when the backend closed the switch itself", async () => {
    api.previewCarpSwitch.mockResolvedValueOnce(plan([{ code: "partner_without_dhcp", params: { service: "kea", partners: "fw-b" } }]));
    api.executeCarpSwitch.mockResolvedValueOnce({ status: "acknowledged", message: "x" });
    render(<CarpSwitchControl host={host} state={state} onChanged={vi.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: /carp.switchToPartner/ }));
    await screen.findByText(/maint.notice.partner_without_dhcp/);
    fireEvent.change(screen.getByLabelText("carp.confirmHostnameAria"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: /carp.executeEnter/ }));
    await screen.findByText(/carp.autoConfirmedEnter/);
  });

  it("says that the operation stays open when the roles were not there in time", async () => {
    api.previewCarpSwitch.mockResolvedValueOnce(plan());
    api.executeCarpSwitch.mockResolvedValueOnce({ status: "submitted", message: "x" });
    await openPreviewAndRun();
    await screen.findByText("carp.stillOpen");
  });
});
