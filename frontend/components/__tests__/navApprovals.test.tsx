import "@/test/viewport";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import { ALL_PERMISSIONS, summary } from "@/test/approvals";

// R18 F2: the entry "Approvals" in the navigation, the side menu and the command palette. It exists only while the duty is on (or requests are open)
// and the account may read approvals; the number on it is what waits for an approver, or the own open requests for everybody else.
const s = vi.hoisted(() => ({ summary: null as unknown, permissions: [] as string[], summaryCalls: 0 }));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("next/navigation", () => ({ usePathname: () => "/dashboard", useRouter: () => ({ push: () => {} }) }));
vi.mock("@/lib/api", () => ({
  api: {
    me: () => Promise.resolve({ authenticated: true, username: "julian", role: "admin", permissions: s.permissions }),
    logout: () => Promise.resolve(),
    listHosts: () => Promise.resolve([]),
    search: () => Promise.resolve([]),
    approvalSummary: () => { s.summaryCalls += 1; return Promise.resolve(s.summary); },
    listApprovals: () => Promise.resolve([]),
  },
}));

import { CommandPalette } from "@/components/CommandPalette";
import { Nav, approvalsNavItem, navGroups } from "@/components/Nav";
import { NavDrawer } from "@/components/NavDrawer";
import { OPEN_COMMAND_PALETTE_EVENT } from "@/lib/events";
import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";

const as = (perms: string[], sum: unknown) => { s.permissions = perms; s.summary = sum; };
const decider = [...ALL_PERMISSIONS, "approvals.read", "approvals.request", "approvals.decide"];
const operator = [...ALL_PERMISSIONS, "approvals.read", "approvals.request"];

beforeEach(() => { document.body.replaceChildren(); resetApprovalStore(); forgetPermissions(); s.summaryCalls = 0; });

const subNav = () => screen.findByRole("navigation", { name: "nav.subNavigation" });

describe("navigation: the entry only exists when approvals are in play", () => {
  it("duty off and nothing open: no entry in the sub navigation and no dot", async () => {
    as(decider, summary({ enabled: false, mode: "off" }));
    setViewport(1440);
    render(<Nav />);
    const sub = await subNav();
    await waitFor(() => expect(s.summaryCalls).toBeGreaterThan(0));
    await act(async () => {});
    expect(sub.querySelector('a[href="/approvals"]')).toBeNull();
    expect(screen.queryByTestId("approvals-dot")).toBeNull();
  });

  it("duty on: the entry is the last page of the fleet group, with the number waiting for an approver", async () => {
    as(decider, summary({ open: 4, waiting_for_me: 3, mine_open: 1 }));
    setViewport(1440);
    render(<Nav />);
    const link = await waitFor(() => { const a = document.querySelector('a[href="/approvals"]'); expect(a).not.toBeNull(); return a as HTMLElement; });
    expect(link).toHaveTextContent("nav.items.approvals");
    expect(within(link).getByTestId("approvals-count")).toHaveTextContent("3");
    expect(Array.from((await subNav()).querySelectorAll("a")).map((a) => a.getAttribute("href"))).toEqual(["/dashboard", "/hosts", "/cluster", "/updates", "/approvals"]);
    expect(screen.getByTestId("approvals-dot")).toBeInTheDocument();    // the group says that something waits
  });

  it("an account that cannot decide sees its own open requests", async () => {
    as(operator, summary({ open: 4, waiting_for_me: 3, mine_open: 2 }));
    setViewport(1440);
    render(<Nav />);
    const link = await waitFor(() => { const a = document.querySelector('a[href="/approvals"]'); expect(a).not.toBeNull(); return a as HTMLElement; });
    expect(within(link).getByTestId("approvals-count")).toHaveTextContent("2");
  });

  it("a zero shows no number and no dot, but the entry stays while the duty is on", async () => {
    as(decider, summary({ open: 0, waiting_for_me: 0 }));
    setViewport(1440);
    render(<Nav />);
    const link = await waitFor(() => { const a = document.querySelector('a[href="/approvals"]'); expect(a).not.toBeNull(); return a as HTMLElement; });
    expect(within(link).queryByTestId("approvals-count")).toBeNull();
    expect(screen.queryByTestId("approvals-dot")).toBeNull();
  });

  it("duty off but requests still open: the entry stays until they are done", async () => {
    as(operator, summary({ enabled: false, mode: "off", open: 2, mine_open: 2 }));
    setViewport(1440);
    render(<Nav />);
    await waitFor(() => expect(document.querySelector('a[href="/approvals"]')).not.toBeNull());
  });

  it("an account without approvals.read never sees it, and a server that refuses the summary shows nothing", async () => {
    as(ALL_PERMISSIONS.filter((p) => p !== "approvals.read"), summary({ open: 1, waiting_for_me: 1, mine_open: 1 }));
    setViewport(1440);
    render(<Nav />);
    await subNav();
    await act(async () => {});
    await act(async () => {});
    expect(s.summaryCalls).toBe(0);      // V-04: the question is not even asked (it would only collect a 403 in the console)
    expect(document.querySelector('a[href="/approvals"]')).toBeNull();
    expect(screen.queryByTestId("approvals-dot")).toBeNull();       // not even the dot on the group: the number is theirs to see or not at all
  });

  it("the entry is not part of navGroups (so every list that walks them is what it was before)", () => {
    expect(navGroups.flatMap((g) => g.items).some((i) => i.href === "/approvals")).toBe(false);
    expect(approvalsNavItem.keywords).toEqual(expect.arrayContaining(["Vier-Augen", "Approval", "Antrag", "Freigabe"]));
  });
});

describe("side menu on a phone", () => {
  it("lists the entry with the same number", async () => {
    as(decider, summary({ open: 4, waiting_for_me: 3 }));
    setViewport(390);
    render(<NavDrawer open onClose={() => {}} pathname="/dashboard" onLogout={() => {}} id="menu" />);
    const link = await waitFor(() => { const a = document.querySelector('a[href="/approvals"]'); expect(a).not.toBeNull(); return a as HTMLElement; });
    expect(link).toHaveTextContent("nav.items.approvals");
    expect(within(link).getByTestId("approvals-count")).toHaveTextContent("3");
    expect(link.className).toContain("min-h-11");                       // a finger-sized target
  });

  it("is untouched while the duty is off", async () => {
    as(decider, summary({ enabled: false, mode: "off" }));
    setViewport(390);
    render(<NavDrawer open onClose={() => {}} pathname="/dashboard" onLogout={() => {}} id="menu" />);
    await waitFor(() => expect(s.summaryCalls).toBeGreaterThan(0));
    await act(async () => {});
    expect(document.querySelector('a[href="/approvals"]')).toBeNull();
  });
});

describe("command palette", () => {
  async function openPalette() {
    setViewport(1440);
    render(<CommandPalette />);
    act(() => { window.dispatchEvent(new Event(OPEN_COMMAND_PALETTE_EVENT)); });
    return await screen.findByRole("dialog");
  }

  it("finds Approvals by its own word and by the keywords", async () => {
    as(decider, summary({ open: 1, waiting_for_me: 1 }));
    const dialog = await openPalette();
    await waitFor(() => expect(s.summaryCalls).toBeGreaterThan(0));
    const input = within(dialog).getByRole("textbox");
    for (const word of ["Vier-Augen", "Approval", "Antrag", "Freigabe"]) {
      fireEvent.change(input, { target: { value: word } });
      // (the matching part of a label is wrapped in its own element, so look at the text of the whole entry)
      await waitFor(() => expect(within(dialog).getAllByRole("button").some((b) => b.textContent?.includes("nav.items.approvals"))).toBe(true));
    }
  });

  it("does not offer it while the duty is off", async () => {
    as(decider, summary({ enabled: false, mode: "off" }));
    const dialog = await openPalette();
    await waitFor(() => expect(s.summaryCalls).toBeGreaterThan(0));
    await act(async () => {});
    fireEvent.change(within(dialog).getByRole("textbox"), { target: { value: "Approval" } });
    expect(within(dialog).queryAllByRole("button").some((b) => b.textContent?.includes("nav.items.approvals"))).toBe(false);
  });
});
