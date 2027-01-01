import { fireEvent, render, screen, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// The settings as pages (1.48): the overview with its search, the list beside every page, and what an account is offered. Replaces the tests of the
// areas of the single settings page (Q-1 "Approvals" is a page of its own, A-11 "Git export" is one, too).
const held = vi.hoisted(() => ({ permissions: new Set<string>(), known: true }));
const nav = vi.hoisted(() => ({ pathname: "/settings", replace: vi.fn() }));
const lang = vi.hoisted(() => ({
  t: (key: string) => key, ts: (s: string) => s, locale: "en-GB", language: "en", setLanguage: () => {}, errorMessage: () => "x",
}));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("next/navigation", () => ({ usePathname: () => nav.pathname, useRouter: () => ({ replace: nav.replace, push: vi.fn() }) }));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
vi.mock("@/lib/usePermissions", () => ({ usePermissions: () => ({ loaded: true, known: held.known, permissions: held.permissions, readOnly: false }) }));

import { SettingsOverview } from "@/components/settings/SettingsOverview";
import { SettingsShell } from "@/components/settings/SettingsShell";
import { SETTINGS_PAGES, settingsHref } from "@/lib/settingsPages";

const links = (scope: HTMLElement) => within(scope).queryAllByRole("link").map((a) => a.getAttribute("href"));
const all = SETTINGS_PAGES.map((p) => settingsHref(p.slug));

beforeEach(() => {
  held.known = true;
  held.permissions = new Set(["settings.view", "approvals.read", "backups.settings", "audit.export"]);
  nav.pathname = "/settings";
  nav.replace.mockReset();
});

describe("the overview of the settings", () => {
  it("links every page, approvals and the Git export each with one of their own", () => {
    const { container } = render(<SettingsOverview />);
    expect(links(container).filter((h) => h?.startsWith("/settings/"))).toEqual(all);
    expect(all).toContain("/settings/approvals");
    expect(all).toContain("/settings/git-export");
  });

  it("finds a page by the words people use for it, in both languages", () => {
    const { container } = render(<SettingsOverview />);
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "webhook" } });
    expect(links(container).filter((h) => h?.startsWith("/settings/"))).toEqual(["/settings/notifications", "/settings/audit-export"].filter((h) => links(container).includes(h)));
    expect(links(container)).toContain("/settings/notifications");
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "Zweiter Faktor" } });
    expect(links(container).filter((h) => h?.startsWith("/settings/"))).toEqual(["/settings/account"]);
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "gibt es nicht" } });
    expect(screen.getByText("settings.noMatch")).toBeInTheDocument();
  });

  it("offers no page about approvals or backups to an account that may not read them", () => {
    held.permissions = new Set(["settings.read"]);
    const { container } = render(<SettingsOverview />);
    for (const gone of ["/settings/approvals", "/settings/backups", "/settings/git-export", "/settings/audit-export"]) expect(links(container)).not.toContain(gone);
    expect(links(container)).toContain("/settings/account");
  });

  it("hides nothing while the rights are not known yet (the server decides anyway)", () => {
    held.known = false;
    held.permissions = new Set(["settings.view"]);
    const { container } = render(<SettingsOverview />);
    expect(links(container)).toContain("/settings/approvals");
  });
});

describe("the frame of a settings page", () => {
  it("lists all pages beside it, marks the current one and leads back", () => {
    nav.pathname = "/settings/approvals";
    render(<SettingsShell><p>content</p></SettingsShell>);
    const list = screen.getByRole("navigation", { name: "settings.pagesLabel" });
    expect(links(list)).toEqual(all);
    expect(within(list).getByRole("link", { name: "settings.page.approvals" })).toHaveAttribute("aria-current", "page");
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("settings.page.approvals");
    expect(screen.getByRole("link", { name: "settings.title" })).toHaveAttribute("href", "/settings");
    expect(screen.getByText("content")).toBeInTheDocument();
  });

  it.each([["/settings/nonsense", []], ["/settings/approvals", ["settings.view"]]])("sends %s back to the overview", (pathname, permissions) => {
    nav.pathname = pathname;
    held.permissions = new Set(permissions);
    render(<SettingsShell><p>content</p></SettingsShell>);
    expect(nav.replace).toHaveBeenCalledWith("/settings");
    expect(screen.queryByText("content")).toBeNull();
  });
});
