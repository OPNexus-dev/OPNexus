import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { summary } from "@/test/approvals";

// R18 F2: the switch "new approval requests and their outcome" among the notification switches. It is only there while the duty is on and
// the server knows it (it sends the field); everything else about saving is as for the other switches.
const m = vi.hoisted(() => ({ settings: vi.fn(), notificationSettings: vi.fn(), saveNotificationSettings: vi.fn(), approvalSummary: vi.fn(), listApprovals: vi.fn() }));
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", setLanguage: () => {},
  errorMessage: (e: unknown) => `err:${(e as { code?: string }).code ?? (e as Error).message}`,
}));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/components/ThemeProvider", () => ({ useTheme: () => ({ theme: "light", setTheme: () => {} }) }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => true, useHolds: () => true, usePermissions: () => ({ loaded: true, known: true, permissions: new Set<string>(["settings.view", "notifications.read", "system_settings.read", "system.status", "logs.read", "governance.read", "ha.status"]), readOnly: false }) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
for (const name of [
  "TwoFactorSection", "NotificationChannelsSection", "OpnexusUpdateSection", "HaSection", "RolesSection", "OidcSection", "ApprovalSettingsSection", "CleanupSettings",
  "BackupSettingsSection", "GuiAccessSection", "WebCertificateSection", "SystemSettingsSection", "AuditExportSection",
] as const) vi.doMock(`@/components/${name}`, () => ({ [name]: () => null }));

import { resetApprovalStore } from "@/lib/approval";

const notify = (extra: Record<string, unknown> = {}) => ({
  webhook_enabled: false, webhook_url: null, webhook_signing_secret_set: false, email_enabled: false, smtp_host: null, smtp_port: 587, smtp_security: "starttls",
  smtp_username: null, smtp_password_set: false, smtp_from_address: null, smtp_to_addresses: [],
  host_offline_enabled: true, cert_expiring_enabled: true, rule_drift_enabled: true, revert_failed_enabled: true, maintenance_unknown_enabled: true,
  carp_health_enabled: true, nat_drift_enabled: true, network_drift_enabled: true, carp_auto_revert_failed_enabled: true, scheduled_maintenance_failed_enabled: true,
  backup_failed_enabled: true, compliance_alerts_enabled: false, gateway_down_enabled: true, resource_threshold_enabled: false, service_down_enabled: false,
  rollout_problems_enabled: true, api_rights_enabled: true, ha_alerts_enabled: true, server_disk_enabled: true, server_disk_threshold_pct: 90,
  gateway_loss_threshold_pct: 20, gateway_delay_threshold_ms: 500, disk_threshold_pct: 90, memory_threshold_pct: 95, swap_threshold_pct: 50, load_per_cpu_threshold: 2,
  alert_confirm_samples: 3, resource_confirm_samples: 5, service_watchlist: [], language: "auto", poll_interval_seconds: 300, updated_at: "2026-12-01T00:00:00Z", version: "v1", ...extra,
});

let SettingsPage: typeof import("../page").default;
beforeEach(async () => {
  window.history.replaceState(null, "", "/");
  window.scrollTo = () => {};
  Object.values(m).forEach((fn) => fn.mockReset());
  resetApprovalStore();
  m.settings.mockResolvedValue({ username: "admin", theme: "light", language: "en", setup_done: true, deploy_confirm_window_seconds: 60, session_lifetime_seconds: 3600 });
  m.listApprovals.mockResolvedValue([]);
  SettingsPage = (await import("../page")).default;
});

async function openNotifications() {
  render(<SettingsPage />);
  fireEvent.click(await screen.findByRole("button", { name: "settings.nav.notifications" }));
  await screen.findByText("settings.notify.events");
}
const switchBox = () => screen.queryByRole("checkbox", { name: "approvals.settings.notifyEvent" }) as HTMLInputElement | null;

describe("the switch for approval notifications", () => {
  it("is shown while the duty is on, reflects the server's value, and is saved with the others", async () => {
    m.approvalSummary.mockResolvedValue(summary());
    m.notificationSettings.mockResolvedValue(notify({ approval_requests_enabled: true }));
    await openNotifications();
    await waitFor(() => expect(switchBox()).not.toBeNull());
    expect(switchBox()!.checked).toBe(true);
    const save = screen.getByRole("button", { name: "common.save" });
    expect(save).toBeDisabled();
    fireEvent.click(switchBox()!);
    expect(save).toBeEnabled();
    m.saveNotificationSettings.mockResolvedValue(notify({ approval_requests_enabled: false, version: "v2" }));
    fireEvent.click(save);
    await waitFor(() => expect(m.saveNotificationSettings).toHaveBeenCalledTimes(1));
    expect(m.saveNotificationSettings.mock.calls[0][0]).toMatchObject({ approval_requests_enabled: false, expected_version: "v1" });
    await waitFor(() => expect(switchBox()!.checked).toBe(false));
  });

  it("is not shown while the duty is off, but the saved value is not lost when something else is saved", async () => {
    m.approvalSummary.mockResolvedValue(summary({ enabled: false, mode: "off" }));
    m.notificationSettings.mockResolvedValue(notify({ approval_requests_enabled: false }));
    await openNotifications();
    await waitFor(() => expect(m.approvalSummary).toHaveBeenCalled());
    expect(switchBox()).toBeNull();
    fireEvent.change(await screen.findByDisplayValue("300"), { target: { value: "600" } });
    m.saveNotificationSettings.mockResolvedValue(notify({ approval_requests_enabled: false, poll_interval_seconds: 600, version: "v2" }));
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.saveNotificationSettings).toHaveBeenCalled());
    expect(m.saveNotificationSettings.mock.calls[0][0].approval_requests_enabled).toBe(false);
  });

  it("a server that does not know it sends no field: no switch, and none is sent back", async () => {
    m.approvalSummary.mockResolvedValue(summary());
    m.notificationSettings.mockResolvedValue(notify());
    await openNotifications();
    await waitFor(() => expect(m.approvalSummary).toHaveBeenCalled());
    expect(switchBox()).toBeNull();
    fireEvent.change(await screen.findByDisplayValue("300"), { target: { value: "600" } });
    m.saveNotificationSettings.mockResolvedValue(notify({ poll_interval_seconds: 600, version: "v2" }));
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.saveNotificationSettings).toHaveBeenCalled());
    expect(m.saveNotificationSettings.mock.calls[0][0]).not.toHaveProperty("approval_requests_enabled");
  });
});
