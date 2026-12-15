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
  listHosts: vi.fn(), hostMaintenance: vi.fn(), me: vi.fn(), previewMaintenance: vi.fn(), acknowledgeMaintenance: vi.fn(),
}));
vi.mock("@/lib/api", async (original) => ({ ...(await original<typeof import("@/lib/api")>()), api }));

import { ApiError } from "@/lib/api";
import UpdatesPage from "@/app/updates/page";

const HOST = { id: "h1", name: "fw-a", enabled: true, base_url: "https://fw-a.test", cluster_name: "ha", carp_status: "BACKUP" };
const NOTICE = { code: "partner_without_dhcp", params: { service: "kea", partners: "fw-b" } };
const PENDING = "Eine frühere Wartungsaktion (CARP-Übergabe auf fw-b) im Host/Cluster muss zuerst geprüft und abgeschlossen werden.";
const state = (extra: Record<string, unknown> = {}, update: string[] = []) => ({
  host_name: "fw-a", base_url: "https://fw-a.test", version: "26.7.10", running: "ready", firmware_status: "update", firmware_message: "",
  last_check: null, reboot_required: false, backup: null, backup_fresh: true, carp_status: "BACKUP", cluster_name: "ha", peers: [],
  packages: {}, upgrade_sets: {}, actions: { reboot: [], update, major_update: ["x"] }, notices: [], ...extra,
});
const read = (s: unknown, operations: unknown[] = []) => ({ state: s, error: null, operations });
const op = { id: "o1", host_id: "h1", action: "carp_enter", status: "submitted", created_at: new Date().toISOString(), expires_at: new Date().toISOString(), actor: "admin", message: "" };
const upstream = () => new ApiError(502, "x", "UPSTREAM_REQUEST_FAILED");

describe("Updates page: advice, named blocker, retry", () => {
  beforeEach(() => {
    Object.values(api).forEach((f) => f.mockReset());
    api.listHosts.mockResolvedValue([HOST]);
    api.me.mockResolvedValue({ role: "read_only" });   // no automatic update check
  });

  it("shows the DHCP advice next to the downtime sentence of the update preview", async () => {
    api.hostMaintenance.mockResolvedValue(read(state()));
    api.previewMaintenance.mockResolvedValue({ preview_id: "p", expires_at: new Date(Date.now() + 300000).toISOString(), action: "update", state: state({ notices: [NOTICE] }) });
    render(<UpdatesPage />);
    fireEvent.click(await screen.findByRole("button", { name: /updates.prepareUpdate/ }));
    await screen.findByText("updates.downtimeShort");
    expect(screen.getByText(/maint.notice.partner_without_dhcp/)).toBeInTheDocument();
  });

  it("shows no advice when there is none", async () => {
    api.hostMaintenance.mockResolvedValue(read(state()));
    api.previewMaintenance.mockResolvedValue({ preview_id: "p", expires_at: new Date(Date.now() + 300000).toISOString(), action: "update", state: state() });
    render(<UpdatesPage />);
    fireEvent.click(await screen.findByRole("button", { name: /updates.prepareUpdate/ }));
    await screen.findByText("updates.downtimeShort");
    expect(screen.queryByText(/maint.notice/)).toBeNull();
  });

  it("offers 'try again' after one failed read of the preview and opens it on the second try", async () => {
    api.hostMaintenance.mockResolvedValue(read(state()));
    api.previewMaintenance.mockRejectedValueOnce(upstream()).mockResolvedValueOnce({ preview_id: "p", expires_at: new Date(Date.now() + 300000).toISOString(), action: "update", state: state() });
    render(<UpdatesPage />);
    fireEvent.click(await screen.findByRole("button", { name: /updates.prepareUpdate/ }));
    fireEvent.click(await screen.findByRole("button", { name: "maint.retry" }));
    await screen.findByText("updates.downtimeShort");
    expect(api.previewMaintenance).toHaveBeenCalledTimes(2);
  });

  it("offers no retry for a preview that was refused", async () => {
    api.hostMaintenance.mockResolvedValue(read(state()));
    api.previewMaintenance.mockRejectedValueOnce(new ApiError(409, "x", "ACTION_NOT_ALLOWED"));
    render(<UpdatesPage />);
    fireEvent.click(await screen.findByRole("button", { name: /updates.prepareUpdate/ }));
    await screen.findByText("updates.previewFailed");
    expect(screen.queryByRole("button", { name: "maint.retry" })).toBeNull();
  });

  it("explains the open earlier action by name (the old sentence without a name still gets the generic text)", async () => {
    api.hostMaintenance.mockResolvedValue(read(state({ actions: { reboot: [PENDING], update: [PENDING], major_update: [PENDING] } }), [op]));
    render(<UpdatesPage />);
    await screen.findByText("fw-a");
    // the blocker is shown in the tooltip of the locked button: hover it
    fireEvent.focus(await screen.findByRole("button", { name: /updates.prepareUpdate/ }).then((b) => b.closest("span") ?? b));
    const text = await screen.findAllByText(/updates.blocker.pending.named/);
    expect(text[0].textContent).toContain("maint.action.carp_enter");
    expect(text[0].textContent).toContain("fw-b");
  });

  it("repeats the confirmation in the finish window after one failed read", async () => {
    api.hostMaintenance.mockResolvedValue(read(state(), [op]));
    api.acknowledgeMaintenance.mockRejectedValueOnce(upstream()).mockResolvedValueOnce({ ...op, status: "acknowledged" });
    render(<UpdatesPage />);
    fireEvent.click(await screen.findByRole("button", { name: /updates.reviewFinish/ }));
    fireEvent.change(await screen.findByLabelText("maint.finishHostnameAria"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: /maint.saveFinish/ }));
    fireEvent.click(await screen.findByRole("button", { name: "maint.retry" }));
    await waitFor(() => expect(api.acknowledgeMaintenance).toHaveBeenCalledTimes(2));
  });
});
