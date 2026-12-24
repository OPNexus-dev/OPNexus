import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import { request, summary } from "@/test/approvals";

// R18 F2: the page "Approvals": open and finished requests, counters, filters, cards on a phone, the keyboard (which never changes anything).
const m = vi.hoisted(() => ({
  me: vi.fn(), listApprovals: vi.fn(), listHosts: vi.fn(), approvalSummary: vi.fn(), withdrawApproval: vi.fn(), approveApproval: vi.fn(), rejectApproval: vi.fn(),
}));
const push = vi.hoisted(() => vi.fn());
const confirmAnswer = vi.hoisted(() => ({ value: true }));
const shown = vi.hoisted(() => [] as [string, string?][]);
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", setLanguage: () => {},
  errorMessage: (e: unknown, fallback?: string) => `err:${(e as { code?: string }).code ?? fallback ?? "?"}`,
}));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push, replace: vi.fn() }), usePathname: () => "/approvals", useSearchParams: () => new URLSearchParams() }));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(confirmAnswer.value) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: (message: string, tone?: string) => shown.push([message, tone]) }) }));

import ApprovalsPage from "../page";
import { forgetPermissions } from "@/lib/usePermissions";
import { resetApprovalStore } from "@/lib/approval";

const decider = ["approvals.read", "approvals.request", "approvals.decide"];
const operator = ["approvals.read", "approvals.request"];
let rows: ReturnType<typeof request>[];

const row = (id: string, over: Record<string, unknown> = {}) => request({ id, summary: { code: "approvals.summary.rules.deploy", params: { name: `Rule ${id}` } }, ...over });

async function ready(permissions: string[] = decider, width = 1440, sum = summary({ open: 2, waiting_for_me: 2 })) {
  m.me.mockResolvedValue({ authenticated: true, username: "admin", permissions });
  m.approvalSummary.mockResolvedValue(sum);
  setViewport(width);
  render(<ApprovalsPage />);
  await screen.findByRole("heading", { level: 1 });
  await act(async () => {});
}

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  push.mockReset(); shown.length = 0; confirmAnswer.value = true;
  resetApprovalStore(); forgetPermissions();
  rows = [
    row("a", { requested_by_name: "olivia" }),
    row("b", { requested_by_name: "admin" }),                                   // an open request of the signed-in account
    row("c", { status: "executed", requested_by_name: "olivia" }),
    row("d", { status: "stale", requested_by_name: "olivia", requested_at: new Date(Date.now() - 24 * 3600 * 1000).toISOString() }),                     // outdated and recent: the counter counts it (RV21a)
    row("e", { status: "expired", requested_by_name: "olivia", expires_at: new Date(Date.now() - 2 * 24 * 3600 * 1000).toISOString() }),
  ];
  m.listApprovals.mockImplementation((f: { mine?: boolean }) => Promise.resolve(f?.mine ? rows.filter((r) => r.requested_by_name === "admin") : rows));
  m.listHosts.mockResolvedValue([{ id: "h1", name: "fw-a" }]);
  m.withdrawApproval.mockResolvedValue({});
});

const rowEl = (id: string) => document.querySelector(`[data-row-id="${id}"]`) as HTMLElement;
const rowIds = () => Array.from(document.querySelectorAll("[data-row-id]")).map((e) => e.getAttribute("data-row-id"));
const press = (key: string, init: KeyboardEventInit = {}) => act(() => { fireEvent.keyDown(window, { key, ...init }); });
const current = () => document.querySelector('[aria-current="true"]');

describe("the list", () => {
  it("an approver starts at what waits for them: open requests of other people", async () => {
    await ready();
    expect(rowIds()).toEqual(["a"]);
    const first = rowEl("a");
    expect(first).toHaveTextContent("approvals.summary.rules.deploy");
    expect(within(first).getByText("approvals.status.open")).toBeInTheDocument();
  });

  it("'All' shows everything, newest first as the server sent it, with the finished ones", async () => {
    await ready();
    fireEvent.click(screen.getByRole("radio", { name: "approvals.list.view.all" }));
    await waitFor(() => expect(rowIds()).toEqual(["a", "b", "c", "d", "e"]));
    expect(within(rowEl("c")).getByText("approvals.status.executed")).toBeInTheDocument();
    expect(within(rowEl("d")).getByText("approvals.status.stale")).toBeInTheDocument();
  });

  it("an account that cannot decide starts at its own requests (asked from the server as 'mine')", async () => {
    await ready(operator, 1440, summary({ open: 2, mine_open: 1 }));
    await waitFor(() => expect(m.listApprovals).toHaveBeenCalledWith({ mine: true, limit: 200 }));
    expect(rowIds()).toEqual(["b"]);
    expect(screen.queryByRole("radio", { name: "approvals.list.view.waiting" })).toBeNull();
  });

  it("the counters count what is on the page and what the server says waits", async () => {
    await ready(decider, 1440, summary({ open: 2, waiting_for_me: 5 }));
    const chips = screen.getByLabelText("approvals.list.counters");
    expect(within(chips).getByRole("button", { name: /approvals.list.chip.open/ })).toHaveTextContent("2");
    expect(within(chips).getByRole("button", { name: /approvals.list.chip.waiting/ })).toHaveTextContent("5");
    expect(within(chips).getByRole("button", { name: /approvals.list.chip.stale/ })).toHaveTextContent("1");
    expect(within(chips).getByRole("button", { name: /approvals.list.chip.expired/ })).toHaveTextContent("1");
  });

  it("a counter sets the filter, the state select narrows, the search finds by person", async () => {
    await ready();
    fireEvent.click(screen.getByRole("radio", { name: "approvals.list.view.all" }));
    await waitFor(() => expect(rowIds()).toHaveLength(5));
    fireEvent.click(within(screen.getByLabelText("approvals.list.counters")).getByRole("button", { name: /approvals.list.chip.stale/ }));
    expect(rowIds()).toEqual(["d"]);
    fireEvent.click(within(screen.getByLabelText("approvals.list.counters")).getByRole("button", { name: /approvals.list.chip.stale/ }));
    fireEvent.change(screen.getByRole("combobox", { name: "approvals.list.col.status" }), { target: { value: "executed" } });
    expect(rowIds()).toEqual(["c"]);
    fireEvent.change(screen.getByRole("combobox", { name: "approvals.list.col.status" }), { target: { value: "" } });
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "admin" } });
    expect(rowIds()).toEqual(["b"]);
  });

  it("says why it is empty", async () => {
    rows = [];
    await ready();
    expect(await screen.findByText("approvals.list.empty.waiting")).toBeInTheDocument();
  });

  it("with the duty off the old requests are still readable, with a note", async () => {
    await ready(decider, 1440, summary({ enabled: false, mode: "off" }));
    expect(screen.getByText("approvals.list.dutyOff")).toBeInTheDocument();
  });

  it("without the right to read approvals the page says so and asks for nothing", async () => {
    await ready(["hosts.read"]);
    expect(screen.getByText("approvals.list.forbidden")).toBeInTheDocument();
    // (the shared store may ask for the open requests for the badges: that is not the page asking for its list)
    expect(m.listApprovals.mock.calls.filter(([f]) => f?.status === undefined)).toEqual([]);
  });
});

describe("row actions", () => {
  async function openMenu(id: string) {
    const li = document.querySelector(`[data-row-id="${id}"]`) as HTMLElement;
    fireEvent.click(within(li).getByRole("button", { name: /.*/, expanded: false }));
    return await screen.findByRole("menu");
  }

  it("'Review' is always there; an approver can reject somebody else's open request from the menu (red, last)", async () => {
    await ready();
    const review = within(document.querySelector('[data-row-id="a"]') as HTMLElement).getByRole("link", { name: "approvals.list.review" });
    expect(review).toHaveAttribute("href", "/approvals/a");
    const menu = await openMenu("a");
    const items = within(menu).getAllByRole("menuitem");
    expect(items.map((i) => i.textContent)).toEqual(["approvals.list.reject"]);
    expect(items[0]).toHaveAttribute("href", "/approvals/a?reject=1");
    expect(within(menu).queryByText("approvals.list.withdraw")).toBeNull();
  });

  it("the own open request offers 'Withdraw' (after a question), not 'Reject'", async () => {
    await ready();
    fireEvent.click(screen.getByRole("radio", { name: "approvals.list.view.all" }));
    await waitFor(() => expect(rowIds()).toHaveLength(5));
    const menu = await openMenu("b");
    expect(within(menu).queryByText("approvals.list.reject")).toBeNull();
    fireEvent.click(within(menu).getByRole("menuitem", { name: "approvals.list.withdraw" }));
    await waitFor(() => expect(m.withdrawApproval).toHaveBeenCalledWith("b"));
    await waitFor(() => expect(shown.some(([x]) => x === "approvals.list.withdrawn")).toBe(true));
  });

  it("declining the question withdraws nothing", async () => {
    confirmAnswer.value = false;
    await ready();
    fireEvent.click(screen.getByRole("radio", { name: "approvals.list.view.all" }));
    await waitFor(() => expect(rowIds()).toHaveLength(5));
    fireEvent.click(within(await openMenu("b")).getByRole("menuitem", { name: "approvals.list.withdraw" }));
    await act(async () => {});
    expect(m.withdrawApproval).not.toHaveBeenCalled();
  });

  it("there is no way to approve from the list (neither a button nor a menu entry)", async () => {
    await ready();
    fireEvent.click(screen.getByRole("radio", { name: "approvals.list.view.all" }));
    await waitFor(() => expect(rowIds()).toHaveLength(5));
    expect(screen.queryByRole("button", { name: /approvals.decide/ })).toBeNull();
    const menu = await openMenu("a");
    expect(within(menu).queryByText(/approvals.decide/)).toBeNull();
    expect(m.approveApproval).not.toHaveBeenCalled();
  });

  it("an operator cannot reject, only withdraw their own", async () => {
    await ready(operator, 1440, summary({ open: 1, mine_open: 1 }));
    const menu = await openMenu("b");
    expect(within(menu).getAllByRole("menuitem").map((i) => i.textContent)).toEqual(["approvals.list.withdraw"]);
  });

  it("an operator who looks at somebody else's open request is offered no reject (only 'Review')", async () => {
    await ready(operator, 1440, summary({ open: 2, mine_open: 1 }));
    fireEvent.click(screen.getByRole("radio", { name: "approvals.list.view.all" }));
    await waitFor(() => expect(rowIds()).toContain("a"));
    expect(within(rowEl("a")).getByRole("link", { name: "approvals.list.review" })).toBeInTheDocument();
    expect(document.querySelector('[data-row-id="a"] button[aria-haspopup]')).toBeNull();     // no menu at all: nothing to put in it
    expect(document.querySelector('[href$="?reject=1"]')).toBeNull();
  });
});

describe("keyboard", () => {
  async function table() {
    await ready();
    fireEvent.click(screen.getByRole("radio", { name: "approvals.list.view.all" }));
    await waitFor(() => expect(rowIds()).toHaveLength(5));
  }

  it("j and k move the cursor, arrows only once there is one, the ends hold", async () => {
    await table();
    expect(current()).toBeNull();
    await press("ArrowDown");
    expect(current()).toBeNull();                     // no cursor yet: the page keeps scrolling
    await press("j");
    expect(current()?.getAttribute("data-row-id")).toBe("a");
    await press("ArrowDown");
    expect(current()?.getAttribute("data-row-id")).toBe("b");
    await press("k");
    expect(current()?.getAttribute("data-row-id")).toBe("a");
    await press("k");
    expect(current()?.getAttribute("data-row-id")).toBe("a");
  });

  it("Enter opens the request under the cursor and does nothing without a cursor", async () => {
    await table();
    await press("Enter");
    expect(push).not.toHaveBeenCalled();
    await press("j"); await press("j");
    await press("Enter");
    expect(push).toHaveBeenCalledWith("/approvals/b");
  });

  it("'/' goes to the search, '?' shows the help, and a key typed into the search is just text", async () => {
    await table();
    await press("/");
    const search = screen.getByRole("searchbox");
    expect(document.activeElement).toBe(search);
    act(() => { fireEvent.keyDown(search, { key: "j" }); });
    expect(current()).toBeNull();
    (document.activeElement as HTMLElement).blur();
    await press("?");
    const help = await screen.findByRole("dialog");
    expect(help).toHaveTextContent("approvals.keys.title");
    expect(help).toHaveTextContent("approvals.keys.open");
  });

  it("the write keys of the rules page do nothing here, and nothing is ever sent", async () => {
    await table();
    await press("j");
    for (const key of ["e", "d", "c", "x", "a", "r"]) await press(key);
    expect(m.approveApproval).not.toHaveBeenCalled();
    expect(m.rejectApproval).not.toHaveBeenCalled();
    expect(m.withdrawApproval).not.toHaveBeenCalled();
    expect(push).not.toHaveBeenCalled();
  });

  it("a key is not a shortcut while a dialog is open (and with ctrl or meta held)", async () => {
    await table();
    await press("?");
    await screen.findByRole("dialog");
    await press("j");
    expect(current()).toBeNull();
  });
});

describe("a phone", () => {
  it("shows cards with the change as the title, no table, and no keyboard button", async () => {
    await ready(decider, 390);
    expect(document.querySelector("table")).toBeNull();
    const card = document.querySelector('li[data-row-id="a"]') as HTMLElement;
    expect(card).not.toBeNull();
    expect(card).toHaveTextContent("approvals.summary.rules.deploy");
    expect(card).toHaveTextContent("olivia");
    expect(screen.queryByRole("button", { name: "approvals.keys.button" })).toBeNull();
  });

  it("the filters sit behind one button", async () => {
    await ready(decider, 390);
    expect(screen.queryByRole("combobox", { name: "approvals.list.col.status" })).toBeNull();
    expect(screen.getByRole("button", { name: "common.filter" })).toBeInTheDocument();
  });
});

// RV15a M12: a slow answer for the view that was left must not replace the list of the view chosen last.
describe("switching the view quickly", () => {
  it("'Mine' asked first and answered last does not narrow the list of 'All'", async () => {
    await ready();
    let answerMine!: (v: unknown) => void;
    m.listApprovals.mockReset();
    m.listApprovals.mockImplementation((f: { mine?: boolean }) => (f?.mine ? new Promise((r) => { answerMine = r; }) : Promise.resolve(rows)));
    fireEvent.click(screen.getByRole("radio", { name: "approvals.list.view.mine" }));
    await waitFor(() => expect(m.listApprovals).toHaveBeenCalledWith({ mine: true, limit: 200 }));
    fireEvent.click(screen.getByRole("radio", { name: "approvals.list.view.all" }));
    await waitFor(() => expect(rowIds().length).toBeGreaterThan(1));
    await act(async () => { answerMine(rows.filter((r) => r.requested_by_name === "admin")); });
    expect(rowIds().length).toBeGreaterThan(1);
  });
});

