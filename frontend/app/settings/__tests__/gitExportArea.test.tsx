import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// A-11: the Git export is a card of the "Backup & export" area of the settings, next to the backups and the audit export, and the link #git-export opens it.
const m = vi.hoisted(() => ({ settings: vi.fn() }));
const held = vi.hoisted(() => ({ permissions: new Set<string>(["settings.view", "backups.settings"]), known: true }));
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", setLanguage: () => {},
  errorMessage: (e: unknown) => `err:${(e as Error).message}`,
}));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/components/ThemeProvider", () => ({ useTheme: () => ({ theme: "light", setTheme: () => {} }) }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => true, useHolds: () => true, usePermissions: () => ({ loaded: true, known: held.known, permissions: held.permissions, readOnly: false }) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
for (const name of [
  "TwoFactorSection", "NotificationChannelsSection", "OpnexusUpdateSection", "HaSection", "RolesSection", "OidcSection", "RuleLifecycleSettingsSection", "CleanupSettings",
  "BackupSettingsSection", "GuiAccessSection", "WebCertificateSection", "SystemSettingsSection", "AuditExportSection", "ApprovalSettingsSection",
] as const) vi.doMock(`@/components/${name}`, () => ({ [name]: () => null }));
vi.doMock("@/components/GitExportSection", () => ({ GitExportSection: () => <section id="git-export" data-testid="git-export-card" /> }));

let SettingsPage: typeof import("../page").default;
beforeEach(async () => {
  window.history.replaceState(null, "", "/");
  window.scrollTo = () => {};
  Element.prototype.scrollIntoView = () => {};      // jsdom has none; the settings page scrolls to the card of a #git-export link
  m.settings.mockReset();
  held.permissions = new Set(["settings.view", "backups.settings"]);
  m.settings.mockResolvedValue({ username: "admin", theme: "light", language: "en", setup_done: true, deploy_confirm_window_seconds: 60, session_lifetime_seconds: 3600 });
  SettingsPage = (await import("../page")).default;
});

describe("Settings > Backup & export > Git export", () => {
  it("the card is in the data area", async () => {
    window.history.replaceState(null, "", "/#data");
    render(<SettingsPage />);
    await waitFor(() => expect(screen.getByRole("button", { name: "settings.nav.data" })).toHaveAttribute("aria-current", "page"));
    expect(await screen.findByTestId("git-export-card")).toBeInTheDocument();
  });

  it("the link #git-export opens that area", async () => {
    window.history.replaceState(null, "", "/#git-export");
    render(<SettingsPage />);
    await waitFor(() => expect(screen.getByRole("button", { name: "settings.nav.data" })).toHaveAttribute("aria-current", "page"));
    expect(await screen.findByTestId("git-export-card")).toBeInTheDocument();
  });

  it("the card is not in the account area", async () => {
    render(<SettingsPage />);
    await screen.findByRole("button", { name: "settings.nav.account" });
    expect(screen.queryByTestId("git-export-card")).toBeNull();
  });
});
