import "@/test/viewport";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import { ALL_PERMISSIONS } from "@/test/approvals";

// R20 WP4: the switch "Blueprints" (Settings > governance, default OFF). With the switch off, nothing about blueprints is visible anywhere: not in the
// menu, the side menu, the command palette or on the hosts page. With it on, the entry is the last page of the policy group, but only for an account
// that may read policies. The snapshot test navApprovalsOff pins that the menus are byte for byte what they were before.
const s = vi.hoisted(() => ({ enabled: false, fail: false, permissions: [] as string[], governanceCalls: 0, runs: [] as unknown[] }));
let pathname = "/rules";
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("next/navigation", () => ({ usePathname: () => pathname, useRouter: () => ({ push: () => {} }) }));
vi.mock("@/lib/api", () => ({
  api: {
    me: () => Promise.resolve({ authenticated: true, username: "julian", role: "admin", permissions: s.permissions }),
    logout: () => Promise.resolve(),
    listHosts: () => Promise.resolve([]),
    search: () => Promise.resolve([]),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    getGovernance: () => { s.governanceCalls += 1; return s.fail ? Promise.reject({ status: 403 }) : Promise.resolve({ blueprints_enabled: s.enabled }); },
    listBlueprintRuns: () => Promise.resolve(s.runs),
  },
}));

import { BlueprintHostAction, BlueprintRunBadge, BlueprintRunHint } from "@/components/BlueprintHostBits";
import { CommandPalette } from "@/components/CommandPalette";
import { Nav, blueprintsNavItem, navGroups } from "@/components/Nav";
import { NavDrawer } from "@/components/NavDrawer";
import { OPEN_COMMAND_PALETTE_EVENT } from "@/lib/events";
import { resetBlueprintSwitch, setBlueprintsEnabled, useBlueprintNav } from "@/lib/blueprintNav";
import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";

const perms = [...ALL_PERMISSIONS, "policy.write", "policy.deploy", "hosts.manage"];
beforeEach(() => {
  document.body.replaceChildren(); resetApprovalStore(); forgetPermissions(); resetBlueprintSwitch();
  s.enabled = false; s.fail = false; s.permissions = perms; s.governanceCalls = 0; s.runs = []; pathname = "/rules";
});
const subNav = () => screen.findByRole("navigation", { name: "nav.subNavigation" });
const hrefs = (nav: HTMLElement) => Array.from(nav.querySelectorAll("a")).map((a) => a.getAttribute("href"));

describe("switch off (the default)", () => {
  it("the policy group is the list of every release before: no entry for blueprints in the bar, and the page is not in navGroups", async () => {
    setViewport(1440);
    render(<Nav />);
    const sub = await subNav();
    await waitFor(() => expect(s.governanceCalls).toBeGreaterThan(0));
    await act(async () => {});
    expect(hrefs(sub)).toEqual(["/rules", "/analysis", "/policy-hierarchy", "/groups", "/aliases", "/categories", "/nat"]);
    expect(navGroups.flatMap((g) => g.items).some((i) => i.href === "/blueprints")).toBe(false);
  });

  it("the side menu and the command palette do not mention blueprints either", async () => {
    setViewport(390);
    render(<><NavDrawer id="d" open onClose={() => {}} pathname="/rules" username="julian" onLogout={() => {}} /><CommandPalette /></>);
    await act(async () => { await new Promise((r) => setTimeout(r, 60)); });
    act(() => { window.dispatchEvent(new Event(OPEN_COMMAND_PALETTE_EVENT)); });
    await screen.findAllByRole("dialog");
    await act(async () => { await new Promise((r) => setTimeout(r, 60)); });
    expect(document.querySelector('a[href^="/blueprints"]')).toBeNull();
    expect(screen.queryByText("blueprints.palette.setup")).toBeNull();
    expect(document.body.textContent).not.toContain("nav.items.blueprints");
  });

  it("the hosts page shows no action and no mark, and does not even ask for the runs", async () => {
    setViewport(1440);
    s.runs = [{ id: "r", host_id: "h1", blueprint_name: "Branch", status: "draft" }];
    const { container } = render(<><BlueprintHostAction /><BlueprintRunBadge run={undefined} /><BlueprintRunHint hostId="h1" /></>);
    await act(async () => { await new Promise((r) => setTimeout(r, 60)); });
    expect(container).toBeEmptyDOMElement();
  });

  it("a server that refuses the settings (no right, offline) is the same as off", async () => {
    s.enabled = true; s.fail = true;
    setViewport(1440);
    render(<Nav />);
    const sub = await subNav();
    await waitFor(() => expect(s.governanceCalls).toBeGreaterThan(0));
    await act(async () => {});
    expect(hrefs(sub)).not.toContain("/blueprints");
  });
});

describe("switch on", () => {
  it("adds the entry as the last page of the policy group", async () => {
    s.enabled = true;
    setViewport(1440);
    render(<Nav />);
    await waitFor(() => expect(document.querySelector('a[href="/blueprints"]')).not.toBeNull());
    expect(hrefs(await subNav())).toEqual(["/rules", "/analysis", "/policy-hierarchy", "/groups", "/aliases", "/categories", "/nat", "/blueprints"]);
    expect(blueprintsNavItem.href).toBe("/blueprints");
  });

  it("is in the side menu and the command palette too, with its own entry that starts the wizard", async () => {
    s.enabled = true;
    setViewport(390);
    render(<><NavDrawer id="d" open onClose={() => {}} pathname="/rules" username="julian" onLogout={() => {}} /><CommandPalette /></>);
    await waitFor(() => expect(document.querySelector('a[href="/blueprints"]')).not.toBeNull());
    act(() => { window.dispatchEvent(new Event(OPEN_COMMAND_PALETTE_EVENT)); });
    const dialogs = await screen.findAllByRole("dialog");
    const palette = dialogs[dialogs.length - 1];
    await waitFor(() => expect(within(palette).getByText("blueprints.palette.setup")).toBeInTheDocument());
    expect(within(palette).getAllByText("nav.items.blueprints").length).toBeGreaterThan(0);   // the page itself and the hint of the wizard entry
  });

  it("an account that may not read policies does not get the entry, even with the switch on", async () => {
    s.enabled = true; s.permissions = ALL_PERMISSIONS.filter((p) => p !== "policy.read");
    pathname = "/hosts";
    setViewport(1440);
    render(<Nav />);
    await waitFor(() => expect(s.governanceCalls).toBeGreaterThan(0));
    await act(async () => { await new Promise((r) => setTimeout(r, 60)); });
    expect(document.querySelector('a[href="/blueprints"]')).toBeNull();
  });

  it("the hook says visible only with the switch on AND the right to read policies (and enabled without the right)", async () => {
    function Probe() { const n = useBlueprintNav(); return <p data-testid="p">{`${n.visible}/${n.enabled}`}</p>; }
    s.enabled = true; s.permissions = ALL_PERMISSIONS;
    const first = render(<Probe />);
    await waitFor(() => expect(screen.getByTestId("p")).toHaveTextContent("true/true"));
    first.unmount();
    resetBlueprintSwitch(); forgetPermissions();
    s.permissions = ALL_PERMISSIONS.filter((p) => p !== "policy.read");
    render(<Probe />);
    await waitFor(() => expect(screen.getByTestId("p")).toHaveTextContent("false/true"));
    await act(async () => { await new Promise((r) => setTimeout(r, 60)); });
    expect(screen.getByTestId("p")).toHaveTextContent("false/true");
  });

  it("follows the settings form at once when the switch is saved", async () => {
    setViewport(1440);
    render(<Nav />);
    await subNav();
    await act(async () => { await new Promise((r) => setTimeout(r, 60)); });
    expect(document.querySelector('a[href="/blueprints"]')).toBeNull();
    act(() => setBlueprintsEnabled(true));
    await waitFor(() => expect(document.querySelector('a[href="/blueprints"]')).not.toBeNull());
    act(() => setBlueprintsEnabled(false));
    await waitFor(() => expect(document.querySelector('a[href="/blueprints"]')).toBeNull());
  });

  it("the hosts page offers the action (a link to the wizard) and marks a host whose set-up is open", async () => {
    s.enabled = true;
    s.runs = [{ id: "run9", host_id: "h1", host_name: "fw-new", blueprint_name: "Branch", status: "ready" }, { id: "run8", host_id: "h2", status: "succeeded" }];
    setViewport(1440);
    render(<><BlueprintHostAction /><BlueprintRunHint hostId="h1" /><BlueprintRunHint hostId="h2" /></>);
    const action = await screen.findByRole("link", { name: /blueprints.hostAction/ });
    expect(action).toHaveAttribute("href", "/blueprints/run/new");
    const hint = await screen.findByRole("status");
    expect(within(hint).getByRole("link", { name: "blueprints.openRun.continue" })).toHaveAttribute("href", "/blueprints/run/run9");
    expect(screen.getAllByRole("status")).toHaveLength(1);   // the finished run of h2 says nothing
  });

  it("an account without the right to deploy sees the action off", async () => {
    s.enabled = true; s.permissions = ["policy.read", "policy.write", "hosts.read", "governance.read"];
    render(<BlueprintHostAction />);
    const button = await screen.findByRole("button", { name: /blueprints.hostAction/ });
    await waitFor(() => expect(button).toBeDisabled());
    expect(screen.queryByRole("link", { name: /blueprints.hostAction/ })).toBeNull();
  });
});
