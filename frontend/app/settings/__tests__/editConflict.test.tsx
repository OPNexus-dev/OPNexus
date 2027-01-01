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

let SettingsArea: typeof import("@/components/settings/SettingsArea").SettingsArea;

beforeEach(async () => {
  window.history.replaceState(null, "", "/");        // the page follows the #area of the address
  window.scrollTo = () => {};
  Object.values(m).forEach((fn) => fn.mockReset());
  m.settings.mockResolvedValue({ username: "admin", theme: "light", language: "en", setup_done: true, deploy_confirm_window_seconds: 60, session_lifetime_seconds: 3600 });
  SettingsArea = (await import("@/components/settings/SettingsArea")).SettingsArea;
});

async function openArea(slug: string) {
  render(<SettingsArea slug={slug} />);
}

describe("Notification settings (R23)", () => {
  it("sends the version, shows the notice on a refusal, keeps the input, reloads, and then uses the new version", async () => {
    m.notificationSettings.mockResolvedValue(notify("v1", 321));
    m.saveNotificationSettings.mockRejectedValueOnce(conflict());
    await openArea("notification-events");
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
    await openArea("logs");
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

describe("Log intake settings: disk guard", () => {
  const GIB = 1024 ** 3;
  const disk = (free: number, paused: boolean) => ({ ...logs("v1", 7), disk_free_bytes: free * GIB, disk_total_bytes: 50 * GIB, ingest_paused: paused });

  it("shows the free disk space without a warning while there is plenty", async () => {
    m.logSettings.mockResolvedValue(disk(30, false));
    await openArea("logs");
    expect(await screen.findByText(/settings\.logs\.diskFree/)).toBeInTheDocument();
    expect(screen.queryByText(/settings\.logs\.diskLow/)).toBeNull();
    expect(screen.queryByText(/settings\.logs\.diskPaused/)).toBeNull();
  });

  it("warns when the disk is filling up", async () => {
    m.logSettings.mockResolvedValue(disk(5, false));
    await openArea("logs");
    expect(await screen.findByText(/settings\.logs\.diskLow/)).toBeInTheDocument();
  });

  it("says so when the import is paused because of the disk", async () => {
    m.logSettings.mockResolvedValue(disk(1, true));
    await openArea("logs");
    expect(await screen.findByText(/settings\.logs\.diskPaused/)).toBeInTheDocument();
  });
});

describe("Log intake settings: what the limit and the disk hold", () => {
  const GB = 1024 ** 3;
  const stored = (perDay: number | null, free: number) => ({ ...logs("v1", 7), used_bytes: 2 * GB, entries: 1000, bytes_per_day: perDay, disk_free_bytes: free, disk_total_bytes: 40 * GB });

  async function show(perDay: number | null, free: number) {
    m.logSettings.mockResolvedValue(stored(perDay, free));
    await openArea("logs");
    await screen.findByText(/settings\.logs\.usage/);
  }

  it("says how many days the limit holds when that is less than the retention", async () => {
    await show(7.6 * GB, 30 * GB);
    expect(screen.getByTestId("logs-limit-short").textContent).toContain('"days":"1.3","retention":7');
    expect(screen.queryByTestId("logs-disk-short")).toBeNull();
  });

  it("warns when the free disk space does not hold it", async () => {
    await show(1 * GB, 4 * GB);                         // 7 GB needed, 2 GB used, 4 GB free of which 2 GB must stay free
    expect(screen.getByTestId("logs-disk-short")).toBeInTheDocument();
    expect(screen.queryByTestId("logs-limit-short")).toBeNull();
  });

  it("says nothing when both fit, or while there is too little to tell the rate", async () => {
    await show(0.5 * GB, 30 * GB);
    expect(screen.queryByTestId("logs-limit-short")).toBeNull();
    expect(screen.queryByTestId("logs-disk-short")).toBeNull();
    expect(screen.getByText(/settings\.logs\.rate/)).toBeInTheDocument();
  });
});
