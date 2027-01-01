import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// Live test E, finding 7: the settings pages must not fire requests the role may not make (a read_only account got 403s). A section whose right is missing is
// not mounted at all; it is the section itself that asks the server, so "not mounted" is "not asked".
const m = vi.hoisted(() => ({ settings: vi.fn() }));
const held = vi.hoisted(() => ({ permissions: new Set<string>(), known: true }));
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", setLanguage: () => {},
  errorMessage: (e: unknown) => `err:${(e as Error).message}`,
}));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/components/ThemeProvider", () => ({ useTheme: () => ({ theme: "light", setTheme: () => {} }) }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => true, useReadOnlyFor: () => true }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => false, useHolds: () => false, usePermissions: () => ({ loaded: true, known: held.known, permissions: held.permissions, readOnly: true }) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
const MARKED = ["OidcSection", "GuiAccessSection", "WebCertificateSection", "OpnexusUpdateSection", "HaSection"] as const;
for (const name of ["TwoFactorSection", "NotificationChannelsSection", "RolesSection", "RuleLifecycleSettingsSection", "CleanupSettings", "BackupSettingsSection", "SystemSettingsSection", "AuditExportSection", "ApprovalSettingsSection"] as const) {
  vi.doMock(`@/components/${name}`, () => ({ [name]: () => null }));
}
for (const name of MARKED) vi.doMock(`@/components/${name}`, () => ({ [name]: () => <section data-testid={name} /> }));

let SettingsArea: typeof import("@/components/settings/SettingsArea").SettingsArea;
beforeEach(async () => {
  window.history.replaceState(null, "", "/");
  window.scrollTo = () => {};
  m.settings.mockReset();
  m.settings.mockResolvedValue({ username: "ro", theme: "light", language: "en", setup_done: true, deploy_confirm_window_seconds: 60, session_lifetime_seconds: 3600 });
  held.known = true;
  SettingsArea = (await import("@/components/settings/SettingsArea")).SettingsArea;
});

const PAGES: [string, (typeof MARKED)[number]][] = [["sso", "OidcSection"], ["gui-access", "GuiAccessSection"], ["web-certificate", "WebCertificateSection"], ["updates", "OpnexusUpdateSection"], ["ha", "HaSection"]];

describe("the settings pages for an account that may only read", () => {
  it.each(PAGES)("/settings/%s mounts no section whose data it may not read and says what is locked", async (slug, name) => {
    held.permissions = new Set(["settings.read", "hosts.read"]);
    render(<SettingsArea slug={slug} />);
    expect(await screen.findByRole("note")).toBeInTheDocument();
    expect(screen.queryByTestId(name)).toBeNull();
  });

  it.each(PAGES)("/settings/%s shows the section to an account that holds the right", async (slug, name) => {
    held.permissions = new Set(["settings.view", "system.status", "ha.status"]);
    render(<SettingsArea slug={slug} />);
    expect(await screen.findByTestId(name)).toBeInTheDocument();
    expect(screen.queryByRole("note")).toBeNull();
  });

  it.each(PAGES)("/settings/%s shows it while the rights are not known on the server side", async (slug, name) => {
    held.known = false;
    held.permissions = new Set();
    render(<SettingsArea slug={slug} />);
    expect(await screen.findByTestId(name)).toBeInTheDocument();
  });
});
