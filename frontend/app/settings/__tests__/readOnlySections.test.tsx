import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// Live test E, finding 7: the areas of the settings page must not fire requests the role may not make (a read_only account got 403s). A section whose right is missing is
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

let SettingsPage: typeof import("../page").default;
beforeEach(async () => {
  window.history.replaceState(null, "", "/");
  window.scrollTo = () => {};
  m.settings.mockReset();
  m.settings.mockResolvedValue({ username: "ro", theme: "light", language: "en", setup_done: true, deploy_confirm_window_seconds: 60, session_lifetime_seconds: 3600 });
  held.known = true;
  SettingsPage = (await import("../page")).default;
});

describe("the settings areas for an account that may only read", () => {
  it("mounts no section whose data it may not read", async () => {
    held.permissions = new Set(["settings.read", "hosts.read"]);
    for (const hash of ["#access", "#system"]) {
      window.history.replaceState(null, "", `/${hash}`);
      const { unmount } = render(<SettingsPage />);
      await waitFor(() => expect(screen.getByRole("button", { name: hash === "#access" ? "settings.nav.access" : "settings.nav.system" })).toHaveAttribute("aria-current", "page"));
      for (const name of MARKED) expect(screen.queryByTestId(name)).toBeNull();
      unmount();
    }
  });

  it("shows them to an account that holds the rights, and while the rights are not known on the server side", async () => {
    held.permissions = new Set(["settings.view", "system.status", "ha.status"]);
    window.history.replaceState(null, "", "/#access");
    const first = render(<SettingsPage />);
    expect(await screen.findByTestId("OidcSection")).toBeInTheDocument();
    expect(screen.getByTestId("GuiAccessSection")).toBeInTheDocument();
    expect(screen.getByTestId("WebCertificateSection")).toBeInTheDocument();
    first.unmount();
    window.history.replaceState(null, "", "/#system");
    held.known = false;
    held.permissions = new Set();
    render(<SettingsPage />);
    expect(await screen.findByTestId("OpnexusUpdateSection")).toBeInTheDocument();
    expect(screen.getByTestId("HaSection")).toBeInTheDocument();
  });
});
