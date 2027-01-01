import { act, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

let pathname = "/audit";
let me: () => Promise<unknown>;
const mounted = vi.fn();
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
const router = { replace: vi.fn(), push: vi.fn() };   // one object: a new router on every render would restart the sign-in check every time
vi.mock("next/navigation", () => ({ usePathname: () => pathname, useRouter: () => router }));
vi.mock("@/components/Nav", () => ({ Nav: () => <nav />, approvalsNavItem: { href: "/approvals" }, blueprintsNavItem: { href: "/blueprints" }, guardedChangeNavItem: { href: "/guarded-change" }, navGroups: [], matchesNav: () => false, isActiveNav: () => false, navLabelKey: () => "x" }));
vi.mock("@/components/CommandPalette", () => ({ CommandPalette: () => null }));
vi.mock("@/components/LoginInfoBanner", () => ({ LoginInfoBanner: () => null }));
vi.mock("@/components/UpdateBanner", () => ({ UpdateBanner: () => null }));
vi.mock("@/components/LanguageProvider", async () => {
  const { englishLanguage } = await import("@/test/language");
  return { useLanguage: () => englishLanguage() };
});
vi.mock("@/lib/api", async () => ({ ApiError: class extends Error {}, api: { me: () => me() } }));

import { AuthGate } from "@/components/AuthGate";
import { navPermission } from "@/lib/navPermission";

function Page() {
  mounted();
  return <p>the page</p>;
}
const flush = async () => { await act(async () => { await Promise.resolve(); await Promise.resolve(); }); };
const account = (permissions: string[] | undefined, role = "custom", role_name?: string) => () => Promise.resolve({ authenticated: true, username: "u", role, role_name, permissions });

beforeEach(() => { mounted.mockClear(); pathname = "/audit"; });

describe("a page opened without its right shows the lock instead of itself (A-15)", () => {
  it("shows the right in plain words and by key, does not mount the page and offers the way back", async () => {
    me = account(["hosts.read"]);
    render(<AuthGate><Page /></AuthGate>);
    await flush();
    expect(mounted).not.toHaveBeenCalled();
    expect(screen.queryByText("the page")).toBeNull();
    const group = screen.getByRole("group", { name: /locked\. You need the right “Read the audit trail and the change report”\./ });
    expect(group).toHaveTextContent("You need the right “Read the audit trail and the change report” to open this page.");
    expect(group).not.toHaveTextContent("audit.read");    // U3b: the right is named in words, the key stays off the screen
    expect(group).toHaveTextContent("Your role “custom” is a custom role");
    expect(screen.getByRole("link", { name: "Back to the dashboard" })).toHaveAttribute("href", "/dashboard");
    expect(screen.getByRole("heading", { level: 1 })).toBeInTheDocument();
  });

  it("names a custom role by the name it was given, not by its key (U3b)", async () => {
    me = account(["hosts.read"], "u3b-viewer", "U3b Viewer");
    render(<AuthGate><Page /></AuthGate>);
    await flush();
    const group = screen.getByRole("group", { name: /locked/ });
    expect(group).toHaveTextContent("Your role “U3b Viewer” is a custom role");
    expect(group).not.toHaveTextContent("u3b-viewer");
  });

  it("opens the page when the right is held", async () => {
    me = account(["hosts.read", "audit.read"]);
    render(<AuthGate><Page /></AuthGate>);
    await flush();
    expect(screen.getByText("the page")).toBeInTheDocument();
    expect(screen.queryByRole("group", { name: /locked/ })).toBeNull();
  });

  it("a server that does not say what the account holds locks nothing, as the menu", async () => {
    me = account(undefined, "admin");
    render(<AuthGate><Page /></AuthGate>);
    await flush();
    expect(screen.getByText("the page")).toBeInTheDocument();
  });

  it("a page without an entry in the table is never locked", async () => {
    pathname = "/about";
    me = account(["hosts.read"]);
    render(<AuthGate><Page /></AuthGate>);
    await flush();
    expect(screen.getByText("the page")).toBeInTheDocument();
  });

  it("an account without hosts.read gets no link to the dashboard (it is locked as well)", async () => {
    pathname = "/dashboard";
    me = account(["audit.read"]);
    render(<AuthGate><Page /></AuthGate>);
    await flush();
    expect(screen.getByRole("group", { name: /locked/ })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Back to the dashboard" })).toBeNull();
  });

  const PAGES: [string, string][] = [
    ["/dashboard", "hosts.read"], ["/hosts", "hosts.read"], ["/hosts/abc", "hosts.read"], ["/cluster", "hosts.read"], ["/network/dns", "hosts.read"], ["/addresses", "hosts.read"],
    ["/hostsystem", "hosts.read"], ["/rules", "policy.read"], ["/analysis", "policy.read"], ["/policy-hierarchy", "policy.read"], ["/groups", "policy.read"],
    ["/aliases", "policy.read"], ["/categories", "policy.read"], ["/nat", "policy.read"], ["/ipsec", "vpn.read"], ["/openvpn", "vpn.read"], ["/wireguard", "vpn.read"],
    ["/vpn", "vpn.read"], ["/certificates", "certificates.read"], ["/logs", "logs.read"], ["/security", "security.read"], ["/audit", "audit.read"], ["/plugins", "hosts.read"],
    ["/updates", "maintenance.read"], ["/rollouts", "maintenance.read"], ["/users", "users.read"], ["/config", "config.export"], ["/overlay", "settings.read"],
    ["/approvals", "approvals.read"], ["/blueprints", "policy.read"],
  ];

  it.each(PAGES)("%s needs %s: locked without it (the page is not mounted), open with it", async (path, right) => {
    expect(navPermission(path)).toBe(right);
    pathname = path;
    me = account(["something.else"]);
    const closed = render(<AuthGate><Page /></AuthGate>);
    await flush();
    expect(mounted).not.toHaveBeenCalled();
    expect(screen.getByRole("group", { name: /locked/ })).toBeInTheDocument();
    closed.unmount();
    me = account([right]);
    render(<AuthGate><Page /></AuthGate>);
    await flush();
    expect(mounted).toHaveBeenCalled();
  });
});
