import "@/test/viewport";
import { act, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import { ALL_PERMISSIONS } from "@/test/approvals";

// The switch "Guarded Change" (Settings > governance, default OFF): off = no menu entry (the menus are those before Guarded Change, pinned by the
// navApprovalsOff snapshots); on = the last page of the policy group, after the blueprints. A Guarded Change lock stays visible either way
// (HostGuardedChange), and the switch never stops a running guard.
const s = vi.hoisted(() => ({ guarded_change: false, blueprints: false, permissions: [] as string[] }));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("next/navigation", () => ({ usePathname: () => "/rules", useRouter: () => ({ push: () => {} }) }));
vi.mock("@/lib/api", () => ({
  api: {
    me: () => Promise.resolve({ authenticated: true, username: "julian", role: "admin", permissions: s.permissions }),
    logout: () => Promise.resolve(),
    listHosts: () => Promise.resolve([]),
    search: () => Promise.resolve([]),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    getGovernance: () => Promise.resolve({ blueprints_enabled: s.blueprints, guarded_change_enabled: s.guarded_change }),
    listBlueprintRuns: () => Promise.resolve([]),
  },
}));

import { Nav, guardedChangeNavItem, navGroups } from "@/components/Nav";
import { resetBlueprintSwitch } from "@/lib/blueprintNav";
import { resetGuardedChangeSwitch, setGuardedChangeEnabled } from "@/lib/guardedChangeNav";
import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";

beforeEach(() => {
  document.body.replaceChildren(); resetApprovalStore(); forgetPermissions(); resetBlueprintSwitch(); resetGuardedChangeSwitch();
  s.guarded_change = false; s.blueprints = false; s.permissions = [...ALL_PERMISSIONS, "policy.write", "policy.deploy"];
});
const subNav = () => screen.findByRole("navigation", { name: "nav.subNavigation" });
const hrefs = (nav: HTMLElement) => Array.from(nav.querySelectorAll("a")).map((a) => a.getAttribute("href"));

describe("Guarded Change switch", () => {
  it("off (the default): no entry, and the page is not in the fixed menu list", async () => {
    setViewport(1440);
    render(<Nav />);
    const sub = await subNav();
    await act(async () => { await new Promise((r) => setTimeout(r, 50)); });
    expect(hrefs(sub)).not.toContain("/guarded-change");
    expect(navGroups.flatMap((g) => g.items.map((i) => i.href))).not.toContain("/guarded-change");
  });

  it("on: the last page of the policy group", async () => {
    s.guarded_change = true; s.blueprints = true;
    setViewport(1440);
    render(<Nav />);
    await waitFor(() => expect(document.querySelector('a[href="/guarded-change"]')).not.toBeNull());
    expect(hrefs(await subNav())).toEqual(["/rules", "/nat", "/aliases", "/groups", "/blocklist", "/ids", "/analysis", "/guarded-change"]);
    expect(guardedChangeNavItem.href).toBe("/guarded-change");
  });

  it("follows the settings form at once (after the server's answer was applied)", async () => {
    setViewport(1440);
    render(<Nav />);
    await subNav();
    await act(async () => { await new Promise((r) => setTimeout(r, 50)); });   // the first answer ("off") is in
    expect(document.querySelector('a[href="/guarded-change"]')).toBeNull();
    act(() => setGuardedChangeEnabled(true));
    await waitFor(() => expect(document.querySelector('a[href="/guarded-change"]')).not.toBeNull());
  });

  it("stays hidden from an account that may not read policies", async () => {
    s.guarded_change = true; s.permissions = ["hosts.read"];
    setViewport(1440);
    render(<Nav />);
    await act(async () => { await new Promise((r) => setTimeout(r, 80)); });
    expect(document.querySelector('a[href="/guarded-change"]')).toBeNull();
  });
});
