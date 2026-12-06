import "@/test/viewport";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";

// R18 F2, "off": with the approval duty switched off (the default) the navigation, the side menu and the command palette are exactly what they were
// before the duty existed. The snapshots in __snapshots__ were taken from the tree BEFORE the approval entry went in and must not change.
let pathname = "/dashboard";
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("next/navigation", () => ({ usePathname: () => pathname, useRouter: () => ({ push: () => {} }) }));
vi.mock("@/lib/api", () => {
  const api = {
    me: () => Promise.resolve({
      authenticated: true, username: "julian", role: "admin",
      permissions: ["hosts.read", "policy.read", "vpn.read", "certificates.read", "logs.read", "security.read", "audit.read", "maintenance.read", "users.read", "config.export", "settings.read", "approvals.read", "approvals.request", "approvals.decide"],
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
import { Nav } from "@/components/Nav";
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
});
