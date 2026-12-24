import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// Q-1: Approvals is an area of the settings page of its own (it was one of seven cards in "Sign-in & access"). The old links #approvals keep
// working, #approval-areas opens the same area, and an account that may not read approvals does not get an empty area.
const m = vi.hoisted(() => ({ settings: vi.fn(), approvalSummary: vi.fn(), listApprovals: vi.fn() }));
const held = vi.hoisted(() => ({ permissions: new Set<string>(["settings.view", "approvals.read"]), known: true }));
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
  "BackupSettingsSection", "GuiAccessSection", "WebCertificateSection", "SystemSettingsSection", "AuditExportSection",
] as const) vi.doMock(`@/components/${name}`, () => ({ [name]: () => null }));
vi.doMock("@/components/ApprovalSettingsSection", () => ({ ApprovalSettingsSection: () => <section id="approvals" data-testid="approvals-card" /> }));

let SettingsPage: typeof import("../page").default;
beforeEach(async () => {
  window.history.replaceState(null, "", "/");
  window.scrollTo = () => {};
  Object.values(m).forEach((fn) => fn.mockReset());
  held.permissions = new Set(["settings.view", "approvals.read"]);
  held.known = true;
  m.settings.mockResolvedValue({ username: "admin", theme: "light", language: "en", setup_done: true, deploy_confirm_window_seconds: 60, session_lifetime_seconds: 3600 });
  m.listApprovals.mockResolvedValue([]);
  m.approvalSummary.mockResolvedValue({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 });
  SettingsPage = (await import("../page")).default;
});

describe("Settings > Approvals", () => {
  it("is an area of its own in the navigation, next to Sign-in & access", async () => {
    render(<SettingsPage />);
    const approvals = await screen.findByRole("button", { name: "settings.nav.approvals" });
    expect(approvals).not.toHaveAttribute("aria-current");
    expect(screen.getByRole("button", { name: "settings.nav.access" })).toBeInTheDocument();
  });

  it.each(["#approvals", "#approval-areas", "#approvals"])("the link %s opens the area with the card", async (hash) => {
    window.history.replaceState(null, "", `/${hash}`);
    render(<SettingsPage />);
    await waitFor(() => expect(screen.getByRole("button", { name: "settings.nav.approvals" })).toHaveAttribute("aria-current", "page"));
    expect(await screen.findByTestId("approvals-card")).toBeInTheDocument();
  });

  it("the card is not in the access area any more", async () => {
    window.history.replaceState(null, "", "/#access");
    render(<SettingsPage />);
    await waitFor(() => expect(screen.getByRole("button", { name: "settings.nav.access" })).toHaveAttribute("aria-current", "page"));
    expect(screen.queryByTestId("approvals-card")).toBeNull();
  });

  it("an account that may not read approvals gets no area, and an old link falls back to the first one", async () => {
    held.permissions = new Set(["settings.view"]);
    window.history.replaceState(null, "", "/#approvals");
    render(<SettingsPage />);
    await screen.findByRole("button", { name: "settings.nav.account" });
    expect(screen.queryByRole("button", { name: "settings.nav.approvals" })).toBeNull();
    expect(screen.getByRole("button", { name: "settings.nav.account" })).toHaveAttribute("aria-current", "page");
  });

  it("while the rights are not known yet nothing is hidden (the server decides anyway)", async () => {
    held.known = false;
    render(<SettingsPage />);
    expect(await screen.findByRole("button", { name: "settings.nav.approvals" })).toBeInTheDocument();
  });
});
