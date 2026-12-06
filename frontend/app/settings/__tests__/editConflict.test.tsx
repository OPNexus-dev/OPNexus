import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// R23 (1.43): the notification settings and the log intake settings send their version and report "changed in the meantime".
const m = vi.hoisted(() => ({
  settings: vi.fn(), notificationSettings: vi.fn(), saveNotificationSettings: vi.fn(), logSettings: vi.fn(), saveLogSettings: vi.fn(),
}));
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text,
  locale: "en-GB",
  language: "en",
  setLanguage: () => {},
  errorMessage: (e: unknown) => `err:${(e as { code?: string }).code ?? (e as Error).message}`,
}));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/components/ThemeProvider", () => ({ useTheme: () => ({ theme: "light", setTheme: () => {} }) }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => true, useHolds: () => true, usePermissions: () => ({ loaded: true, permissions: new Set<string>(["settings.view"]), readOnly: false }) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
// The other sections of the page are not under test here.
for (const [path, name] of [
  ["TwoFactorSection", "TwoFactorSection"], ["NotificationChannelsSection", "NotificationChannelsSection"], ["OpnexusUpdateSection", "OpnexusUpdateSection"],
  ["HaSection", "HaSection"], ["RolesSection", "RolesSection"], ["OidcSection", "OidcSection"], ["CleanupSettings", "CleanupSettings"],
  ["BackupSettingsSection", "BackupSettingsSection"], ["GuiAccessSection", "GuiAccessSection"], ["WebCertificateSection", "WebCertificateSection"],
  ["SystemSettingsSection", "SystemSettingsSection"], ["AuditExportSection", "AuditExportSection"],
] as const) vi.doMock(`@/components/${path}`, () => ({ [name]: () => null }));

import { ApiError } from "@/lib/api";

const conflict = () => new ApiError(409, "changed", "EDIT_CONFLICT_BY", { by: "alice", at: "2026-12-04T10:30:00Z" });
const notify = (version: string, poll: number) => ({
  webhook_enabled: false, webhook_url: null, webhook_signing_secret_set: false, email_enabled: false, smtp_host: null, smtp_port: 587, smtp_security: "starttls",
  smtp_username: null, smtp_password_set: false, smtp_from_address: null, smtp_to_addresses: [],
  host_offline_enabled: true, cert_expiring_enabled: true, rule_drift_enabled: true, revert_failed_enabled: true, maintenance_unknown_enabled: true,
  carp_health_enabled: true, nat_drift_enabled: true, network_drift_enabled: true, carp_auto_revert_failed_enabled: true, scheduled_maintenance_failed_enabled: true,
  backup_failed_enabled: true, compliance_alerts_enabled: false, gateway_down_enabled: true, resource_threshold_enabled: false, service_down_enabled: false,
  rollout_problems_enabled: true, api_rights_enabled: true, ha_alerts_enabled: true, server_disk_enabled: true, server_disk_threshold_pct: 90,
  gateway_loss_threshold_pct: 20, gateway_delay_threshold_ms: 500, disk_threshold_pct: 90, memory_threshold_pct: 95, swap_threshold_pct: 50, load_per_cpu_threshold: 2,
  alert_confirm_samples: 3, resource_confirm_samples: 5, service_watchlist: [], language: "auto", poll_interval_seconds: poll, updated_at: "2026-12-01T00:00:00Z", version,
});
const logs = (version: string, retention: number) => ({
  enabled: true, poll_interval_seconds: 30, retention_days: retention, max_size_gb: 10, used_bytes: 0, entries: 0, oldest_at: null, version,
});

let SettingsPage: typeof import("../page").default;

beforeEach(async () => {
  window.history.replaceState(null, "", "/");        // the page follows the #area of the address
  window.scrollTo = () => {};
  Object.values(m).forEach((fn) => fn.mockReset());
  m.settings.mockResolvedValue({ username: "admin", theme: "light", language: "en", setup_done: true, deploy_confirm_window_seconds: 60, session_lifetime_seconds: 3600 });
  SettingsPage = (await import("../page")).default;
});

async function openArea(name: string) {
  render(<SettingsPage />);
  fireEvent.click(await screen.findByRole("button", { name: `settings.nav.${name}` }));
}

describe("Notification settings (R23)", () => {
  it("sends the version, shows the notice on a refusal, keeps the input, reloads, and then uses the new version", async () => {
    m.notificationSettings.mockResolvedValue(notify("v1", 321));
    m.saveNotificationSettings.mockRejectedValueOnce(conflict());
    await openArea("notifications");
    const poll = (await screen.findByDisplayValue("321")) as HTMLInputElement;
    fireEvent.change(poll, { target: { value: "600" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.saveNotificationSettings).toHaveBeenCalledTimes(1));
    expect(m.saveNotificationSettings.mock.calls[0][0]).toMatchObject({ poll_interval_seconds: 600, expected_version: "v1" });
    const notice = await screen.findByTestId("edit-conflict");
    expect(notice).toHaveTextContent("alice");
    expect(poll.value).toBe("600");                                       // nothing typed is lost
    expect(screen.queryByText(/err:EDIT_CONFLICT_BY/)).toBeNull();

    m.notificationSettings.mockResolvedValue(notify("v2", 900));
    fireEvent.click(within(notice).getByRole("button", { name: "editConflict.reload" }));
    await waitFor(() => expect(screen.queryByTestId("edit-conflict")).toBeNull());
    await waitFor(() => expect(poll.value).toBe("900"));
    m.saveNotificationSettings.mockResolvedValue(notify("v3", 600));
    fireEvent.change(poll, { target: { value: "600" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.saveNotificationSettings).toHaveBeenCalledTimes(2));
    expect(m.saveNotificationSettings.mock.calls[1][0].expected_version).toBe("v2");
  });
});

describe("Log intake settings (R23)", () => {
  it("sends the version, shows the notice on a refusal, keeps the input, reloads, and then uses the new version", async () => {
    m.logSettings.mockResolvedValue(logs("v1", 7));
    m.saveLogSettings.mockRejectedValueOnce(conflict());
    await openArea("operation");
    const retention = (await screen.findByDisplayValue("7")) as HTMLInputElement;
    fireEvent.change(retention, { target: { value: "14" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.saveLogSettings).toHaveBeenCalledTimes(1));
    expect(m.saveLogSettings.mock.calls[0][0]).toMatchObject({ retention_days: 14, expected_version: "v1" });
    const notice = await screen.findByTestId("edit-conflict");
    expect(notice).toHaveTextContent("alice");
    expect(retention.value).toBe("14");

    m.logSettings.mockResolvedValue(logs("v2", 30));
    fireEvent.click(within(notice).getByRole("button", { name: "editConflict.reload" }));
    await waitFor(() => expect(screen.queryByTestId("edit-conflict")).toBeNull());
    await waitFor(() => expect(retention.value).toBe("30"));
    m.saveLogSettings.mockResolvedValue(logs("v3", 14));
    fireEvent.change(retention, { target: { value: "14" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.saveLogSettings).toHaveBeenCalledTimes(2));
    expect(m.saveLogSettings.mock.calls[1][0].expected_version).toBe("v2");
  });
});
