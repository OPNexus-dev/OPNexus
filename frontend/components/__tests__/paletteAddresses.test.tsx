import "@/test/viewport";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import { ALL_PERMISSIONS } from "@/test/approvals";

// P2-11 review: the palette hint of an address hit names the kind of source from the interface's own texts, not from a fixed English word of the server.
const s = vi.hoisted(() => ({ hits: [] as unknown[] }));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("next/navigation", () => ({ usePathname: () => "/dashboard", useRouter: () => ({ push: () => {} }) }));
vi.mock("@/lib/api", () => ({
  api: {
    me: () => Promise.resolve({ authenticated: true, username: "julian", role: "admin", permissions: ALL_PERMISSIONS }),
    listHosts: () => Promise.resolve([]),
    search: () => Promise.resolve(s.hits),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
  },
}));

import { CommandPalette } from "@/components/CommandPalette";
import { OPEN_COMMAND_PALETTE_EVENT } from "@/lib/events";
import { forgetPermissions } from "@/lib/usePermissions";

beforeEach(() => { document.body.replaceChildren(); forgetPermissions(); });

describe("the command palette: address hits", () => {
  it("shows the source of a hit as a translated word next to the name and the firewall", async () => {
    s.hits = [{ category: "addresses", id: "h1:kea_reservation:k1:192.0.2.120", title: "192.0.2.120", subtitle: "host-b · fw-a", source: "kea_reservation", href: "/addresses?q=192.0.2.120" },
              { category: "rules", id: "r1", title: "192.0.2.120 rule", subtitle: "pass", href: "/rules" }];
    setViewport(1440);
    render(<CommandPalette />);
    act(() => { window.dispatchEvent(new Event(OPEN_COMMAND_PALETTE_EVENT)); });
    const dialog = await screen.findByRole("dialog");
    fireEvent.change(within(dialog).getByRole("textbox"), { target: { value: "192.0.2.120" } });
    await waitFor(() => expect(within(dialog).getAllByRole("button").some((b) => b.textContent?.includes("host-b · fw-a · addresses.source.kea_reservation"))).toBe(true));
    expect(within(dialog).getAllByRole("button").some((b) => b.textContent?.includes("192.0.2.120 rule") && b.textContent?.includes("pass") && !b.textContent?.includes("addresses.source"))).toBe(true);
  });
});

// A-16: the sub-pages of DNS and DHCP are not in the menus, but the search finds them (by their name and by what is on them).
describe("the command palette: sub-pages of DNS and DHCP", () => {
  it.each([
    ["Relay", "network-dhcp-service"],
    ["Reservierung", "network-dhcp-assignments"],
    ["Split-Brain", "network-dhcp-ha"],
    ["Diagnose", "network-dns-diagnostics"],
    ["Blocklist", "network-dns-access"],
    ["DNSSEC", "network-dns-settings"],
    ["Alle Firewalls", "network-dns-fleet"],
  ])("finds the page for %s", async (query, key) => {
    s.hits = [];
    setViewport(1440);
    render(<CommandPalette />);
    act(() => { window.dispatchEvent(new Event(OPEN_COMMAND_PALETTE_EVENT)); });
    const dialog = await screen.findByRole("dialog");
    fireEvent.change(within(dialog).getByRole("textbox"), { target: { value: query } });
    await waitFor(() => expect(within(dialog).getAllByRole("button").some((b) => b.textContent?.includes(`nav.items.${key}`))).toBe(true));
  });
});
