import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

// U3b B2 + B4 + B5 on the real settings page: a role without the right to read the notification settings gets ONE readable note (no requests, no toasts, no invented
// defaults); "Test webhook" tests the values in the form (unsaved), and leaving a section with input that is not saved asks first.
const m = vi.hoisted(() => ({
  settings: vi.fn(), notificationSettings: vi.fn(), testNotification: vi.fn(), logSettings: vi.fn(),
}));
const held = vi.hoisted(() => ({ permissions: new Set<string>() }));
const toast = vi.hoisted(() => ({ show: vi.fn() }));
const confirmSpy = vi.hoisted(() => vi.fn());
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", async () => {
  const { englishLanguage } = await import("@/test/language");
  const language = englishLanguage();      // one object: the sections ask the server again when `errorMessage` changes between renders
  return { useLanguage: () => language };
});
vi.mock("@/components/ThemeProvider", () => ({ useTheme: () => ({ theme: "light", setTheme: () => {} }) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => toast }));
vi.mock("@/components/ui/Confirm", () => ({ useOptionalConfirm: () => confirmSpy, useConfirm: () => confirmSpy }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
vi.mock("@/lib/usePermissions", () => ({
  useCan: (p: string) => held.permissions.has(p),
  useHolds: (p: string) => held.permissions.has(p),
  usePermissions: () => ({ loaded: true, known: true, permissions: held.permissions, readOnly: false, role: "custom", roleName: "U3b Viewer" }),
}));
vi.mock("@/lib/approval", () => ({ useApprovalSummary: () => ({ loaded: true, summary: null, enabled: false, requires: () => false, refresh: () => {} }) }));
vi.mock("@/lib/ruleLifecycle", () => ({ useRuleLifecycle: () => null }));
for (const name of ["TwoFactorSection", "NotificationChannelsSection", "RolesSection", "RuleLifecycleSettingsSection", "CleanupSettings", "BackupSettingsSection", "SystemSettingsSection", "AuditExportSection", "ApprovalSettingsSection", "OidcSection", "GuiAccessSection", "WebCertificateSection", "OpnexusUpdateSection", "HaSection", "GitExportSection"] as const) {
  vi.doMock(`@/components/${name}`, () => ({ [name]: () => <section data-testid={name} /> }));
}

const serverSettings = {
  webhook_enabled: true, webhook_url: "https://saved.example.com/hook", webhook_signing_secret_set: true, email_enabled: false, smtp_host: "", smtp_port: 587,
  smtp_security: "starttls", smtp_username: "", smtp_password_set: false, smtp_from_address: "", smtp_to_addresses: [], service_watchlist: [],
  gateway_loss_threshold_pct: 20, gateway_delay_threshold_ms: 500, disk_threshold_pct: 90, memory_threshold_pct: 95, swap_threshold_pct: 50, load_per_cpu_threshold: 2,
  alert_confirm_samples: 3, resource_confirm_samples: 5, poll_interval_seconds: 300, version: "v1",
};

let SettingsPage: typeof import("../page").default;
beforeEach(async () => {
  window.scrollTo = () => {};
  for (const fn of Object.values(m)) fn.mockReset();
  toast.show.mockReset();
  confirmSpy.mockReset();
  m.settings.mockResolvedValue({ username: "u", theme: "light", language: "en", setup_done: true, deploy_confirm_window_seconds: 60, session_lifetime_seconds: 3600 });
  m.notificationSettings.mockResolvedValue({ ...serverSettings });
  m.logSettings.mockResolvedValue({});
  m.testNotification.mockResolvedValue({ success: true });
  SettingsPage = (await import("../page")).default;
});

describe("Settings > Notifications for a role that may not read them (U3b B2)", () => {
  it("shows one readable note, asks the server for nothing and shows no form of made-up values", async () => {
    held.permissions = new Set(["settings.read", "hosts.read"]);
    window.history.replaceState(null, "", "/#notifications");
    render(<SettingsPage />);
    const note = await screen.findByText(/Notification settings and channels/);
    expect(note.closest("[role],[data-permission],div")).not.toBeNull();
    expect(screen.getAllByText(/Notification settings and channels/)).toHaveLength(1);
    expect(m.notificationSettings).not.toHaveBeenCalled();
    expect(toast.show).not.toHaveBeenCalled();
    expect(screen.queryByRole("button", { name: "Test webhook" })).toBeNull();
    expect(document.body.textContent).not.toMatch(/notifications\.read|system_settings\.read/);   // rights are named in words
  });
});

describe("Test webhook uses the form (U3b B4)", () => {
  beforeEach(() => { held.permissions = new Set(["settings.read", "settings.write", "notifications.read", "notifications.write", "system_settings.read"]); window.history.replaceState(null, "", "/#notifications"); });

  it("sends the typed address, never the saved one, and no secret unless one was typed", async () => {
    render(<SettingsPage />);
    const url = await screen.findByDisplayValue("https://saved.example.com/hook");
    fireEvent.change(url, { target: { value: "https://draft.example.com/new" } });
    await userEvent.click(screen.getByRole("button", { name: "Test webhook" }));
    await waitFor(() => expect(m.testNotification).toHaveBeenCalledWith("webhook", { webhook_url: "https://draft.example.com/new" }));
    expect(await screen.findByText(/not saved/i)).toBeInTheDocument();     // the notice says that the unsaved values were tested
  });
});

describe("The result of a test sits next to the button that was pressed (RV3)", () => {
  beforeEach(() => { held.permissions = new Set(["settings.read", "settings.write", "notifications.read", "notifications.write", "system_settings.read"]); window.history.replaceState(null, "", "/#notifications"); });

  it("puts the green line into the webhook block, and the red one for the failed e-mail test into the e-mail block", async () => {
    m.notificationSettings.mockResolvedValue({ ...serverSettings, email_enabled: true });
    render(<SettingsPage />);
    await screen.findByDisplayValue("https://saved.example.com/hook");
    const webhookButton = screen.getByRole("button", { name: "Test webhook" });
    await userEvent.click(webhookButton);
    const sent = await screen.findByRole("status");
    expect(webhookButton.closest("fieldset")).toContainElement(sent);
    m.testNotification.mockRejectedValueOnce(new Error("x"));
    const emailButton = screen.getByRole("button", { name: "Test email" });
    await userEvent.click(emailButton);
    const failed = await screen.findByRole("alert");
    expect(emailButton.closest("fieldset")).toContainElement(failed);
    expect(screen.queryByRole("status")).toBeNull();                         // one result line at a time
  });
});

describe("Leaving a settings area with unsaved input (U3b B5)", () => {
  beforeEach(() => { held.permissions = new Set(["settings.read", "settings.write", "notifications.read", "notifications.write", "system_settings.read", "settings.view", "system.status"]); window.history.replaceState(null, "", "/#notifications"); });

  it("asks 'Discard your changes?' and stays when the answer is no", async () => {
    confirmSpy.mockResolvedValue(false);
    render(<SettingsPage />);
    const url = await screen.findByDisplayValue("https://saved.example.com/hook");
    fireEvent.change(url, { target: { value: "https://saved.example.com/hook2" } });
    await userEvent.click(screen.getByRole("button", { name: "Backup & export" }));
    await waitFor(() => expect(confirmSpy).toHaveBeenCalled());
    expect(confirmSpy.mock.calls[0][0]).toContain("Discard your changes?");
    expect(screen.queryByTestId("BackupSettingsSection")).toBeNull();
  });

  it("leaves without asking when nothing was changed", async () => {
    render(<SettingsPage />);
    await screen.findByDisplayValue("https://saved.example.com/hook");
    await userEvent.click(screen.getByRole("button", { name: "Backup & export" }));
    expect(await screen.findByTestId("BackupSettingsSection")).toBeInTheDocument();
    expect(confirmSpy).not.toHaveBeenCalled();
  });
});
