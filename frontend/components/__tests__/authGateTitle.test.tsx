import { act, render } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// 1.47 (A-16): a page with sub-pages names the sub-page in the browser title; a screen reader announces a step between sub-pages by it.
let pathname = "/network/dns";
const NAMES: Record<string, string> = {
  "nav.items.network-dns": "DNS", "nav.items.network-vlans": "VLANs",
  "network.subpages.dns.entries": "Entries", "network.subpages.dns.diagnostics": "Diagnostics", "network.subpages.dns.fleet": "All firewalls",
};
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("next/navigation", () => ({ usePathname: () => pathname, useRouter: () => ({ replace: () => {}, push: () => {} }) }));
vi.mock("@/components/Nav", () => ({
  Nav: () => <nav />, approvalsNavItem: { href: "/approvals" }, blueprintsNavItem: { href: "/blueprints" }, guardedChangeNavItem: { href: "/guarded-change" },
  navGroups: [{ items: [{ href: "/network/dns" }, { href: "/network/vlans" }, { href: "/hostsystem/fleet", owns: ["/hostsystem/rollouts"] }] }],
  matchesNav: (p: string, h: string) => p === h || p.startsWith(h + "/"),
  isActiveNav: (p: string, i: { href: string; owns?: string[] }) => [i.href, ...(i.owns ?? [])].some((h) => p === h || p.startsWith(h + "/")),
  navLabelKey: (href: string) => `nav.items.${href.slice(1).replace(/\//g, "-")}`,
}));
vi.mock("@/components/CommandPalette", () => ({ CommandPalette: () => null }));
vi.mock("@/components/LoginInfoBanner", () => ({ LoginInfoBanner: () => null }));
vi.mock("@/components/UpdateBanner", () => ({ UpdateBanner: () => null }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => ({ t: (key: string) => NAMES[key] ?? key }) }));
vi.mock("@/lib/api", async () => ({ ApiError: class extends Error {}, api: { me: () => Promise.resolve({ authenticated: true, username: "julian", role: "admin" }) } }));

import { AuthGate } from "@/components/AuthGate";

async function titleAt(path: string): Promise<string> {
  pathname = path;
  const view = render(<AuthGate><p>content</p></AuthGate>);
  await act(async () => { await Promise.resolve(); await Promise.resolve(); });
  const title = document.title;
  view.unmount();
  return title;
}

describe("AuthGate: browser title of a sub-page", () => {
  beforeEach(() => { sessionStorage.clear(); });

  it("names the sub-page before the page: 'Diagnostics · DNS · OPNexus'", async () => {
    expect(await titleAt("/network/dns/diagnostics")).toBe("Diagnostics · DNS · OPNexus");
    expect(await titleAt("/network/dns/fleet")).toBe("All firewalls · DNS · OPNexus");
  });

  it("names the default sub-page too, which has no slug in its address", async () => {
    expect(await titleAt("/network/dns")).toBe("Entries · DNS · OPNexus");
  });

  it("changes document.title although the document already has a static <title> first (the metadata one of the layout)", async () => {
    const statik = document.createElement("title");
    statik.textContent = "OPNexus";
    document.head.prepend(statik);
    try {
      expect(await titleAt("/network/dns/diagnostics")).toBe("Diagnostics · DNS · OPNexus");
      expect(document.title).toBe("Diagnostics · DNS · OPNexus");
    } finally {
      statik.remove();
    }
  });

  it("leaves the title of a page without sub-pages as it was", async () => {
    expect(await titleAt("/network/vlans")).toBe("VLANs · OPNexus");
  });

  it("names a page of another address after the menu entry whose area it belongs to", async () => {
    expect(await titleAt("/hostsystem/rollouts")).toBe("fleetSettings.tabs.rollouts · nav.items.hostsystem-fleet · OPNexus");
  });
});
