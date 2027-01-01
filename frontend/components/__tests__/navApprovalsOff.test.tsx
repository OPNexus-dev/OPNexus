import "@/test/viewport";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";

// R18 F2, "off": with the approval duty switched off (the default) the navigation, the side menu and the command palette show no trace of it. The snapshots
// in __snapshots__ must not change by accident. Recorded anew on purpose in 1.48 (IA4, the menu in seven groups); the last test says what "off" means on its own.
let pathname = "/dashboard";
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("next/navigation", () => ({ usePathname: () => pathname, useRouter: () => ({ push: () => {} }) }));
const held = vi.hoisted(() => ["hosts.read", "policy.read", "vpn.read", "certificates.read", "logs.read", "security.read", "audit.read", "maintenance.read", "users.read", "config.export", "settings.read", "approvals.read", "approvals.request", "approvals.decide"]);
vi.mock("@/lib/api", () => {
  const api = {
    me: () => Promise.resolve({
      authenticated: true, username: "julian", role: "admin",
      permissions: held,
    }),
    logout: () => Promise.resolve(),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw-a", base_url: "https://10.0.0.1" }]),
    search: () => Promise.resolve([]),
    // The summary of the approval duty: off, nothing open.
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
  };
  return { api };
});

import { CommandPalette } from "@/components/CommandPalette";
import { Nav, navGroups, navPermission } from "@/components/Nav";
import { NavDrawer } from "@/components/NavDrawer";
import { OPEN_COMMAND_PALETTE_EVENT } from "@/lib/events";
import { forgetPermissions } from "@/lib/usePermissions";
import { resetApprovalStore } from "@/lib/approval";

// React's generated ids (useId) depend on how many components were rendered before; they say nothing about what the menu looks like.
async function snapshotOf(): Promise<string> {
  await act(async () => { await new Promise((r) => setTimeout(r, 80)); });
  return document.body.innerHTML.replace(/ (id|for|aria-labelledby|aria-describedby|aria-controls)="[^"]*"/g, "");
}

beforeEach(() => { document.body.replaceChildren(); resetApprovalStore(); forgetPermissions(); pathname = "/dashboard"; });

describe("approvals off: the menus are unchanged", () => {
  it("desktop navigation with its sub navigation", async () => {
    setViewport(1440);
    render(<Nav />);
    await screen.findByRole("navigation", { name: "nav.subNavigation" });
    expect(await snapshotOf()).toMatchSnapshot();
  });

  it("phone: the side menu", async () => {
    setViewport(390);
    render(<Nav />);
    fireEvent.click(screen.getByRole("button", { name: "nav.openMenu" }));
    await screen.findByRole("dialog");
    expect(await snapshotOf()).toMatchSnapshot();
  });

  it("the command palette lists the same pages", async () => {
    setViewport(1440);
    render(<CommandPalette />);
    act(() => { window.dispatchEvent(new Event(OPEN_COMMAND_PALETTE_EVENT)); });
    await screen.findByRole("dialog");
    await waitFor(() => expect(screen.getAllByRole("button").length).toBeGreaterThan(10));
    expect(await snapshotOf()).toMatchSnapshot();
  });

  // What "unchanged" means, independent of the snapshots (which are recorded anew when the menu itself is changed on purpose).
  it("no entry and no dot; otherwise the side menu is the list of navGroups, entry for entry", async () => {
    setViewport(390);
    render(<NavDrawer id="d" open onClose={() => {}} pathname="/dashboard" username="julian" onLogout={() => {}} />);
    await act(async () => { await new Promise((r) => setTimeout(r, 80)); });
    const listed = Array.from(screen.getByRole("dialog").querySelectorAll("nav a")).map((a) => a.getAttribute("href"));
    const expected = navGroups.flatMap((g) => g.items).filter((i) => !i.hideInNav && (!navPermission(i.href) || held.includes(navPermission(i.href)!))).map((i) => i.href);
    expect(listed).toEqual(expected);
    expect(screen.queryByTestId("approvals-dot")).toBeNull();
  });
});
