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
import { translateServerText } from "@/lib/i18n";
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

  it("the generic open-operation line is a warning (amber), not green", async () => {
    api.previewCarpSwitch.mockResolvedValueOnce(plan());
    api.executeCarpSwitch.mockResolvedValueOnce({ status: "submitted", message: "x", diagnosis: null });
    await openPreviewAndRun();
    const line = await screen.findByText("carp.stillOpen");
    expect(line.className).toContain("amber");
    expect(line.className).not.toContain("emerald");
  });

  it("shows the diagnosis of the backend instead of the generic line, as a warning (R1-8)", async () => {
    api.previewCarpSwitch.mockResolvedValueOnce(plan());
    api.executeCarpSwitch.mockResolvedValueOnce({ status: "submitted", diagnosis: "carp_handover_not_effective", message: "CARP handover not effective: the demotion counter is 0." });
    await openPreviewAndRun();
    const line = await screen.findByText("CARP handover not effective: the demotion counter is 0.");
    expect(line.className).toContain("amber");
    expect(line).toHaveAttribute("role", "alert");
    expect(screen.queryByText("carp.stillOpen")).toBeNull();
  });

  it("shows the diagnosis in English in the English interface, although the answer carries the German source text (S-D1)", async () => {
    const german = "CARP-Übergabe nicht wirksam: Der Wartungsmodus ist gesetzt, aber der Demotion-Zähler dieser Firewall ist 0. Sie senkt ihre Priorität nicht, der Partner übernimmt deshalb nicht. Den Wartungsmodus mit „CARP-Normalbetrieb herstellen“ beenden und die Übergabe wiederholen.";
    const before = lang.ts;
    lang.ts = (text: string) => translateServerText("en", text);
    try {
      api.previewCarpSwitch.mockResolvedValueOnce(plan());
      api.executeCarpSwitch.mockResolvedValueOnce({ status: "submitted", diagnosis: "carp_handover_not_effective", message: german });
      await openPreviewAndRun();
      const line = await screen.findByRole("alert");
      expect(line).toHaveTextContent("CARP handover not effective: maintenance mode is set, but the demotion counter of this firewall is 0. It does not lower its priority, so the partner does not take over. End maintenance mode with \"Restore CARP normal operation\" and repeat the handover.");
      expect(line.textContent).not.toMatch(/[äöüÄÖÜ]|nicht wirksam/);
    } finally { lang.ts = before; }
  });

  it("a confirmed switch stays green", async () => {
    api.previewCarpSwitch.mockResolvedValueOnce(plan());
    api.executeCarpSwitch.mockResolvedValueOnce({ status: "acknowledged", message: "x" });
    await openPreviewAndRun();
    const line = await screen.findByText(/carp.autoConfirmedEnter/);
    expect(line.className).toContain("emerald");
  });
});

describe("CarpSwitchControl: the amber line is about its operation (RV15a H3)", () => {
  const op = (status: string) => ({ id: "op1", host_id: "h1", action: "carp_enter", status, created_at: "", expires_at: "", actor: "x", message: null }) as never;
  beforeEach(() => { api.previewCarpSwitch.mockReset(); api.executeCarpSwitch.mockReset(); });

  async function runOpen() {
    api.previewCarpSwitch.mockResolvedValueOnce(plan());
    api.executeCarpSwitch.mockResolvedValueOnce({ id: "op1", status: "submitted", message: "x" });
    const onChanged = vi.fn();
    const view = render(<CarpSwitchControl host={host} state={state} operations={[]} onChanged={onChanged} />);
    fireEvent.click(screen.getByRole("button", { name: /carp.switchToPartner/ }));
    await screen.findByLabelText("carp.confirmHostnameAria");
    fireEvent.change(screen.getByLabelText("carp.confirmHostnameAria"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: /carp.executeEnter/ }));
    await screen.findByText("carp.stillOpen");
    return view;
  }

  it("goes away when the operation is closed (acknowledged) although the page was not reloaded", async () => {
    const view = await runOpen();
    view.rerender(<CarpSwitchControl host={host} state={state} operations={[op("submitted")] as never} onChanged={vi.fn()} />);
    expect(screen.getByText("carp.stillOpen")).toBeInTheDocument();
    view.rerender(<CarpSwitchControl host={host} state={{ ...state, carp_maintenance_mode: true } as MaintenanceState} operations={[op("acknowledged")] as never} onChanged={vi.fn()} />);
    expect(screen.queryByText("carp.stillOpen")).toBeNull();
  });

  it("goes away when the role changed since (the handover did take effect), and stays while nothing changed", async () => {
    const view = await runOpen();
    view.rerender(<CarpSwitchControl host={host} state={state} operations={[op("submitted")] as never} onChanged={vi.fn()} />);
    expect(screen.getByText("carp.stillOpen")).toBeInTheDocument();
    view.rerender(<CarpSwitchControl host={host} state={{ carp_status: "BACKUP", carp_maintenance_mode: true, peers: [] } as unknown as MaintenanceState} operations={[op("submitted")] as never} onChanged={vi.fn()} />);
    expect(screen.queryByText("carp.stillOpen")).toBeNull();
  });
});

describe("CarpSwitchControl: the way back with an open handover (S-D2)", () => {
  const op = (action: string, status = "submitted") => ({ id: `o-${action}-${status}`, host_id: "h1", action, status, created_at: "", expires_at: "", actor: "x", message: null }) as never;
  const inMaintenance = { carp_status: "MASTER", carp_maintenance_mode: true, peers: [] } as unknown as MaintenanceState;

  beforeEach(() => { api.previewCarpSwitch.mockReset(); api.executeCarpSwitch.mockReset(); });

  it("Restore stays enabled while the failed handover is the only open operation, and the dialog says what happens to it", async () => {
    api.previewCarpSwitch.mockResolvedValueOnce({ ...plan(), action: "carp_leave" });
    render(<CarpSwitchControl host={host} state={inMaintenance} operations={[op("carp_enter")]} onChanged={vi.fn()} />);
    const button = screen.getByRole("button", { name: /carp.restoreNormal/ });
    expect(button).toBeEnabled();
    expect(screen.queryByText("carp.blockedByOpenOperation")).toBeNull();
    fireEvent.click(button);
    expect(await screen.findByText("carp.supersedesHandover")).toBeInTheDocument();
  });

  it("any other open operation still blocks it, and says why in words on the page", () => {
    render(<CarpSwitchControl host={host} state={inMaintenance} operations={[op("carp_enter"), op("reboot")]} onChanged={vi.fn()} />);
    const button = screen.getByRole("button", { name: /carp.restoreNormal/ });
    expect(button).toBeDisabled();
    expect(screen.getByText("carp.blockedByOpenOperation")).toBeVisible();
    expect(button).toHaveAttribute("aria-describedby", "carp-blocked-reason");
  });

  it("the handover itself (not in maintenance mode) is blocked by an open operation, with the reason shown", () => {
    render(<CarpSwitchControl host={host} state={state} operations={[op("update", "unknown")]} onChanged={vi.fn()} />);
    expect(screen.getByRole("button", { name: /carp.switchToPartner/ })).toBeDisabled();
    expect(screen.getByText("carp.blockedByOpenOperation")).toBeVisible();
  });

  it("a reason given by the page (a running roll-out) is shown as it is", () => {
    render(<CarpSwitchControl host={host} state={state} disabled disabledReason="This host belongs to the running rollout." onChanged={vi.fn()} />);
    expect(screen.getByRole("button", { name: /carp.switchToPartner/ })).toBeDisabled();
    expect(screen.getByText("This host belongs to the running rollout.")).toBeVisible();
  });

  it("closed operations and a busy page do not block, and show no reason", () => {
    render(<CarpSwitchControl host={host} state={state} operations={[op("reboot", "acknowledged"), op("carp_enter", "cancelled")]} onChanged={vi.fn()} />);
    expect(screen.getByRole("button", { name: /carp.switchToPartner/ })).toBeEnabled();
  });
});
