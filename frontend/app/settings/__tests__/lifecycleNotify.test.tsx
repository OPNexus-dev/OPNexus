import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// R22-4: the switch "rule reviews due and expiry problems" among the notification switches. It is only there while the rule lifecycle is on and
// the server knows it (it sends the field); everything else about saving is as for the other switches.
const m = vi.hoisted(() => ({ settings: vi.fn(), notificationSettings: vi.fn(), saveNotificationSettings: vi.fn(), approvalSummary: vi.fn(), listApprovals: vi.fn(), getGovernance: vi.fn() }));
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
  "TwoFactorSection", "NotificationChannelsSection", "OpnexusUpdateSection", "HaSection", "RolesSection", "OidcSection", "ApprovalSettingsSection", "RuleLifecycleSettingsSection", "CleanupSettings",
  "BackupSettingsSection", "GuiAccessSection", "WebCertificateSection", "SystemSettingsSection", "AuditExportSection",
] as const) vi.doMock(`@/components/${name}`, () => ({ [name]: () => null }));

import { resetApprovalStore } from "@/lib/approval";
import { forgetRuleLifecycle } from "@/lib/ruleLifecycle";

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
  forgetRuleLifecycle();
  m.settings.mockResolvedValue({ username: "admin", theme: "light", language: "en", setup_done: true, deploy_confirm_window_seconds: 60, session_lifetime_seconds: 3600 });
  m.listApprovals.mockResolvedValue([]);
  m.approvalSummary.mockResolvedValue({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 });
  SettingsPage = (await import("../page")).default;
});

async function openNotifications() {
  render(<SettingsPage />);
  fireEvent.click(await screen.findByRole("button", { name: "settings.nav.notifications" }));
  await screen.findByText("settings.notify.events");
}
const switchBox = () => screen.queryByRole("checkbox", { name: "ruleLifecycle.settings.notifyEvent" }) as HTMLInputElement | null;
const on = { rule_lifecycle_enabled: true, rule_review_interval_days: 365, rule_review_warn_days: 14, rule_expiry_warn_days: 7 };

describe("the switch for the rule lifecycle alerts", () => {
  it("is shown while the lifecycle is on, reflects the server's value, and is saved with the others", async () => {
    m.getGovernance.mockResolvedValue(on);
    m.notificationSettings.mockResolvedValue(notify({ rule_lifecycle_enabled: true }));
    await openNotifications();
    await waitFor(() => expect(switchBox()).not.toBeNull());
    expect(switchBox()!.checked).toBe(true);
    const save = screen.getByRole("button", { name: "common.save" });
    expect(save).toBeDisabled();
    fireEvent.click(switchBox()!);
    expect(save).toBeEnabled();
    m.saveNotificationSettings.mockResolvedValue(notify({ rule_lifecycle_enabled: false, version: "v2" }));
    fireEvent.click(save);
    await waitFor(() => expect(m.saveNotificationSettings).toHaveBeenCalledTimes(1));
    expect(m.saveNotificationSettings.mock.calls[0][0]).toMatchObject({ rule_lifecycle_enabled: false, expected_version: "v1" });
    await waitFor(() => expect(switchBox()!.checked).toBe(false));
  });

  it("is not shown while the lifecycle is off, but the saved value is not lost when something else is saved", async () => {
    m.getGovernance.mockResolvedValue({ ...on, rule_lifecycle_enabled: false });
    m.notificationSettings.mockResolvedValue(notify({ rule_lifecycle_enabled: false }));
    await openNotifications();
    await waitFor(() => expect(m.getGovernance).toHaveBeenCalled());
    expect(switchBox()).toBeNull();
    fireEvent.change(await screen.findByDisplayValue("300"), { target: { value: "600" } });
    m.saveNotificationSettings.mockResolvedValue(notify({ rule_lifecycle_enabled: false, poll_interval_seconds: 600, version: "v2" }));
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.saveNotificationSettings).toHaveBeenCalled());
    expect(m.saveNotificationSettings.mock.calls[0][0].rule_lifecycle_enabled).toBe(false);
  });

  it("a server that does not know it sends no field: no switch, and none is sent back", async () => {
    m.getGovernance.mockResolvedValue(on);
    const settings = notify();
    delete (settings as Record<string, unknown>).rule_lifecycle_enabled;
    m.notificationSettings.mockResolvedValue(settings);
    await openNotifications();
    await waitFor(() => expect(m.getGovernance).toHaveBeenCalled());
    expect(switchBox()).toBeNull();
    fireEvent.change(await screen.findByDisplayValue("300"), { target: { value: "600" } });
    m.saveNotificationSettings.mockResolvedValue(notify({ poll_interval_seconds: 600, version: "v2" }));
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.saveNotificationSettings).toHaveBeenCalled());
    expect(m.saveNotificationSettings.mock.calls[0][0]).not.toHaveProperty("rule_lifecycle_enabled");
  });

  it("the lifecycle settings section is part of the access area and anchored as #rule-lifecycle", async () => {
    window.history.replaceState(null, "", "/#rule-lifecycle");
    m.notificationSettings.mockResolvedValue(notify());
    render(<SettingsPage />);
    await screen.findByRole("button", { name: "settings.nav.access" });
    expect(screen.getByRole("button", { name: "settings.nav.access" })).toHaveAttribute("aria-current", "page");
  });
});
