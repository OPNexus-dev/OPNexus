import { act, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi, type Mock } from "vitest";

let held: string[] | null;
const replace = vi.fn();
const calls: Record<string, Mock<(...args: unknown[]) => unknown>> = {};
let dashboardAnswer: () => Promise<unknown>;
let problemsAnswer: () => Promise<unknown>;

vi.mock("next/navigation", () => ({ useRouter: () => ({ replace, push: vi.fn() }) }));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const api = new Proxy({} as Record<string, unknown>, {
    get: (_t, key: string) => {
      if (key === "me") return () => Promise.resolve(held === null ? { authenticated: true, role: "admin" } : { authenticated: true, role: "custom", permissions: held, read_only: true });
      if (key === "dashboard") return (...a: unknown[]) => { calls.dashboard(...a); return dashboardAnswer(); };
      if (key === "notificationProblems") return (...a: unknown[]) => { calls.notificationProblems(...a); return problemsAnswer(); };
      if (key === "hostMaintenance") return (...a: unknown[]) => { calls.hostMaintenance(...a); return Promise.resolve({ state: { firmware_status: "update" } }); };
      return () => Promise.resolve([]);
    },
  });
  return { ...actual, api };
});

import { forgetPermissions } from "@/lib/usePermissions";
import { AFTER_LOGIN_KEY } from "@/lib/wallboard";
import WallboardPage from "../page";

const summary = {
  hosts: [
    { id: "h1", name: "fw-a", status: "online", carp_status: "MASTER", cluster_name: "pair", gateways: null, api_rights_missing: null },
    { id: "h2", name: "fw-b", status: "online", carp_status: "BACKUP", cluster_name: "pair", gateways: null, api_rights_missing: null },
    { id: "h3", name: "fw-down", status: "offline", carp_status: null, cluster_name: null, gateways: null, api_rights_missing: null },
  ],
  pending_actions: [],
  recent_activity: [{ id: "x", created_at: new Date().toISOString(), actor: "root", kind: "rule", action: "create", status: "success", entity_name: "rule 1", host_name: "fw-a", message: null }],
};
const problems = [
  { id: "p1", problem_type: "host_offline", status: "open", context: { host_name: "fw-down" }, first_detected_at: "2026-12-16T10:00:00Z", last_seen_at: "2026-12-16T10:00:00Z", resolved_at: null, last_notified_at: null, resolved_notified_at: null },
  { id: "p2", problem_type: "rule_drift", status: "open", context: { cluster_name: "pair" }, first_detected_at: "2026-12-16T10:00:00Z", last_seen_at: "2026-12-16T10:01:00Z", resolved_at: null, last_notified_at: null, resolved_notified_at: null },
];
const flush = async () => { await act(async () => { await vi.advanceTimersByTimeAsync(0); }); };

beforeEach(() => {
  vi.useFakeTimers();
  forgetPermissions();
  replace.mockClear();
  sessionStorage.clear();
  for (const k of ["dashboard", "notificationProblems", "hostMaintenance"]) calls[k] = vi.fn();
  held = null;
  dashboardAnswer = () => Promise.resolve(summary);
  problemsAnswer = () => Promise.resolve(problems);
});
afterEach(() => { vi.useRealTimers(); });

describe("wallboard page", () => {
  it("shows the fleet, the alarms by level, the pair and the update, from the read calls only", async () => {
    render(<WallboardPage />);
    await flush();
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("wallboard.title");
    const fleet = screen.getByRole("region", { name: "wallboard.fleet.title" });
    expect(fleet).toHaveTextContent("2");              // online
    expect(fleet).toHaveTextContent("fw-down");        // the offline one is named
    const alarms = screen.getByRole("region", { name: "wallboard.alarms.title" });
    expect(alarms).toHaveTextContent("wallboard.problem.host_offline");
    expect(alarms).toHaveTextContent("wallboard.problem.rule_drift");
    const pair = screen.getByRole("region", { name: "wallboard.ha.title" });
    expect(pair).toHaveTextContent("wallboard.ha.health.ok");
    expect(pair).toHaveTextContent("MASTER");
    // both firewalls of the pair are rows of their own, each with its role (not one run-on line under the cluster name)
    const rows = within(pair).getAllByRole("listitem").filter((li) => /^fw-[ab]/.test(li.textContent ?? ""));
    expect(rows.map((li) => li.textContent)).toEqual(["fw-aMASTER", "fw-bBACKUP"]);
    expect(screen.getByRole("region", { name: "wallboard.updates.title" })).toHaveTextContent("fw-a");
    expect(calls.hostMaintenance).toHaveBeenCalledTimes(2);   // the two reachable firewalls, not the offline one
    expect(screen.queryByRole("button", { name: /save|delete|apply/i })).toBeNull();   // nothing here changes anything
  });

  it("the theme button's accessible name contains its visible text (WCAG 2.5.3, live test B F11)", async () => {
    render(<WallboardPage />);
    await flush();
    const button = screen.getByRole("button", { name: /wallboard\.theme/ });
    expect(button).toHaveTextContent("wallboard.theme");
    expect(button.getAttribute("aria-label")).toContain(button.textContent ?? "never");
  });

  it("fills every row of the grid at two and at three columns, so no tile stands alone (live test B F10)", async () => {
    render(<WallboardPage />);
    await flush();
    const tiles = Array.from(screen.getByRole("region", { name: "wallboard.fleet.title" }).parentElement!.children) as HTMLElement[];
    expect(tiles).toHaveLength(5);
    const span = (el: HTMLElement, prefix: string) => Number(/(?:^|\s)(?:md:|lg:)?col-span-(\d)/.exec(el.className.split(/\s+/).filter((c) => c.startsWith(prefix)).join(" "))?.[1] ?? 1);
    // md = 2 columns, lg = 3 columns: the spans add up to whole rows
    expect(tiles.reduce((n, el) => n + span(el, "md:"), 0) % 2).toBe(0);
    expect(tiles.reduce((n, el) => n + span(el, "lg:"), 0) % 3).toBe(0);
  });

  it("the names in the alarm list wrap instead of being cut off (375 px)", async () => {
    problemsAnswer = () => Promise.resolve([{ ...problems[0], context: { host_name: "a-very-long-firewall-name-of-a-customer" } }]);
    render(<WallboardPage />);
    await flush();
    const name = screen.getByText("a-very-long-firewall-name-of-a-customer");
    expect(name.parentElement?.className).not.toContain("truncate");
    expect(name.parentElement?.className).toContain("overflow-wrap:anywhere");
  });

  it("reads again by itself", async () => {
    render(<WallboardPage />);
    await flush();
    expect(calls.dashboard).toHaveBeenCalledTimes(1);
    await act(async () => { await vi.advanceTimersByTimeAsync(20_000); });
    expect(calls.dashboard).toHaveBeenCalledTimes(2);
    expect(calls.notificationProblems).toHaveBeenCalledTimes(2);
  });

  it("an expired session (401) goes to the sign-in page once, remembers to come back, and stops asking", async () => {
    dashboardAnswer = () => Promise.reject(Object.assign(new Error("no"), { status: 401 }));
    render(<WallboardPage />);
    await flush();
    expect(replace).toHaveBeenCalledWith("/login");
    expect(replace).toHaveBeenCalledTimes(1);
    expect(sessionStorage.getItem(AFTER_LOGIN_KEY)).toBe("/wallboard");
    await act(async () => { await vi.advanceTimersByTimeAsync(120_000); });
    expect(calls.dashboard).toHaveBeenCalledTimes(1);
    expect(replace).toHaveBeenCalledTimes(1);
  });

  it("a failing server keeps the numbers, says the data is old after three missed refreshes, backs off, does not redirect, and heals", async () => {
    render(<WallboardPage />);
    await flush();
    expect(screen.getByTestId("wallboard-freshness")).toHaveTextContent("wallboard.updatedAt");
    dashboardAnswer = () => Promise.reject(Object.assign(new Error("bad gateway"), { status: 502 }));
    await act(async () => { await vi.advanceTimersByTimeAsync(20_000); });     // read 2 fails, next try in 40 s
    const afterFirstFailure = calls.dashboard.mock.calls.length;
    await act(async () => { await vi.advanceTimersByTimeAsync(30_000); });
    expect(calls.dashboard.mock.calls.length).toBe(afterFirstFailure);            // backing off: not yet
    await act(async () => { await vi.advanceTimersByTimeAsync(40_000); });
    expect(screen.getByTestId("wallboard-stale")).toHaveTextContent("wallboard.stale");                          // a banner across the screen, not a small mark
    expect(screen.getByTestId("wallboard-freshness")).toHaveTextContent("wallboard.updatedAt");                  // the time of the last good read stays in the header
    expect(screen.getByRole("region", { name: "wallboard.fleet.title" })).toHaveTextContent("fw-down");   // the last numbers stay
    expect(replace).not.toHaveBeenCalled();
    dashboardAnswer = () => Promise.resolve(summary);
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });
    expect(screen.getByTestId("wallboard-freshness")).toHaveTextContent("wallboard.updatedAt");
    expect(screen.queryByTestId("wallboard-stale")).toBeNull();
  });

  it("a screen that wakes while a read is still waiting does not start a second chain of reads (P12 M2)", async () => {
    let release: (value: unknown) => void = () => {};
    dashboardAnswer = () => new Promise((resolve) => { release = resolve; });          // a backend that does not answer
    render(<WallboardPage />);
    await flush();
    expect(calls.dashboard).toHaveBeenCalledTimes(1);
    for (let n = 0; n < 3; n++) document.dispatchEvent(new Event("visibilitychange"));     // the screen saver switches on and off
    await flush();
    expect(calls.dashboard).toHaveBeenCalledTimes(1);                                     // still the one read that is waiting
    dashboardAnswer = () => Promise.resolve(summary);
    release(summary);
    await flush();
    await flush();
    expect(calls.dashboard).toHaveBeenCalledTimes(2);                                     // ONE more, asked for by the wake-up
    await act(async () => { await vi.advanceTimersByTimeAsync(20_000); });
    expect(calls.dashboard).toHaveBeenCalledTimes(3);
    await act(async () => { await vi.advanceTimersByTimeAsync(40_000); });
    expect(calls.dashboard).toHaveBeenCalledTimes(5);                                     // one read every 20 s: one chain, not two or four
  });

  it("an account with hosts.read only asks for nothing else and says so on the tiles that need more", async () => {
    held = ["hosts.read"];
    render(<WallboardPage />);
    await flush();
    await flush();
    expect(calls.dashboard).toHaveBeenCalled();
    expect(calls.notificationProblems).not.toHaveBeenCalled();
    expect(calls.hostMaintenance).not.toHaveBeenCalled();
    expect(screen.getByRole("region", { name: "wallboard.alarms.title" })).toHaveTextContent("wallboard.noAccess");
    expect(screen.getByRole("region", { name: "wallboard.updates.title" })).toHaveTextContent("wallboard.noAccess");
    expect(screen.queryByRole("region", { name: "wallboard.activity.title" })).toBeNull();   // the audit trail needs audit.read
  });

  it("an account without hosts.read gets a message and no request", async () => {
    held = ["policy.read"];
    render(<WallboardPage />);
    await flush();
    await flush();
    expect(screen.getByText("wallboard.noAccessAll")).toBeInTheDocument();
    expect(calls.dashboard).not.toHaveBeenCalled();
  });
});


/** jsdom has no layout: a fixed box of 300 px and rows of 100 px each, so the fit of a list can be tested. */
function mockLayout(boxHeight: number) {
  const rowBottom = (el: Element) => (Array.from(el.parentElement!.children).filter((c) => c.hasAttribute("data-fit-row")).indexOf(el) + 1) * 100;
  const client = vi.spyOn(HTMLElement.prototype, "clientHeight", "get").mockReturnValue(boxHeight);
  const rect = vi.spyOn(Element.prototype, "getBoundingClientRect").mockImplementation(function (this: Element) {
    const bottom = this.hasAttribute("data-fit-row") ? rowBottom(this) : 0;
    return { top: 0, bottom, left: 0, right: 0, width: 0, height: 0, x: 0, y: 0, toJSON: () => ({}) } as DOMRect;
  });
  const media = vi.fn().mockReturnValue({ matches: true, addEventListener: vi.fn(), removeEventListener: vi.fn() });
  vi.stubGlobal("matchMedia", media);
  window.matchMedia = media as unknown as typeof window.matchMedia;
  return () => { client.mockRestore(); rect.mockRestore(); vi.unstubAllGlobals(); };
}
const manyProblems = (n: number) => Array.from({ length: n }, (_, i) => ({ ...problems[0], id: `m${i}`, context: { host_name: `fw-${i}` } }));

describe("wallboard on a wall display", () => {
  it("shows as many rows as fit and \"+ N more\" for the rest, never a scrollbar (list cut at the box height)", async () => {
    const restore = mockLayout(300);
    try {
      problemsAnswer = () => Promise.resolve(manyProblems(12));
      render(<WallboardPage />);
      await flush();
      const alarms = screen.getByRole("region", { name: "wallboard.alarms.title" });
      // 300 px box, 100 px rows, 32 px for the "+ N more" line: two rows fit above it
      expect(alarms.querySelectorAll("li[data-fit-row]")).toHaveLength(2);
      expect(alarms.querySelector('[data-testid="wallboard-more"]')).toHaveTextContent("wallboard.more");
      expect(alarms.querySelector('[data-testid="wallboard-more"]')).toBeTruthy();
    } finally { restore(); }
  });

  it("shows every row without a \"+ N more\" line when they all fit", async () => {
    const restore = mockLayout(300);
    try {
      problemsAnswer = () => Promise.resolve(manyProblems(3));
      render(<WallboardPage />);
      await flush();
      const alarms = screen.getByRole("region", { name: "wallboard.alarms.title" });
      expect(alarms.querySelectorAll("li[data-fit-row]")).toHaveLength(3);
      expect(alarms.querySelector('[data-testid="wallboard-more"]')).toBeNull();
    } finally { restore(); }
  });

  it("keeps the worst first: the rows that are cut are the least severe ones", async () => {
    const restore = mockLayout(300);
    try {
      problemsAnswer = () => Promise.resolve([
        ...Array.from({ length: 5 }, (_, i) => ({ ...problems[1], id: `w${i}`, context: { host_name: `warn-${i}` } })),
        { ...problems[0], id: "c", context: { host_name: "critical-one" } },
      ]);
      render(<WallboardPage />);
      await flush();
      const alarms = screen.getByRole("region", { name: "wallboard.alarms.title" });
      expect(alarms).toHaveTextContent("critical-one");
      expect(alarms.querySelectorAll("li[data-fit-row]")).toHaveLength(2);
    } finally { restore(); }
  });

  it("measures again when the data changes", async () => {
    const restore = mockLayout(300);
    try {
      problemsAnswer = () => Promise.resolve(manyProblems(12));
      render(<WallboardPage />);
      await flush();
      const alarms = screen.getByRole("region", { name: "wallboard.alarms.title" });
      expect(alarms.querySelectorAll("li[data-fit-row]")).toHaveLength(2);
      problemsAnswer = () => Promise.resolve(manyProblems(1));
      await act(async () => { await vi.advanceTimersByTimeAsync(20_000); });
      expect(alarms.querySelectorAll("li[data-fit-row]")).toHaveLength(1);
      expect(alarms.querySelector('[data-testid="wallboard-more"]')).toBeNull();
    } finally { restore(); }
  });

  it("scales the text of this page only: the class is on the root element while the page is open", async () => {
    const { unmount } = render(<WallboardPage />);
    await flush();
    expect(document.documentElement.classList.contains("wallboard-active")).toBe(true);
    unmount();
    expect(document.documentElement.classList.contains("wallboard-active")).toBe(false);
  });
});

describe("old data", () => {
  const fail = () => { dashboardAnswer = () => Promise.reject(Object.assign(new Error("bad gateway"), { status: 500 })); };

  it("is a full-width banner and the numbers are dimmed; both go away when the data is fresh again", async () => {
    render(<WallboardPage />);
    await flush();
    const grid = screen.getByRole("region", { name: "wallboard.fleet.title" }).parentElement!;
    expect(screen.queryByTestId("wallboard-stale")).toBeNull();
    expect(grid.getAttribute("data-stale")).toBeNull();
    fail();
    await act(async () => { await vi.advanceTimersByTimeAsync(120_000); });
    expect(screen.getByTestId("wallboard-stale")).toHaveTextContent("wallboard.stale");
    expect(grid.getAttribute("data-stale")).toBe("true");
    expect(grid.className).toContain("opacity-40");
    dashboardAnswer = () => Promise.resolve(summary);
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });
    expect(screen.queryByTestId("wallboard-stale")).toBeNull();
    expect(grid.getAttribute("data-stale")).toBeNull();
  });

  it("is announced once when it starts and once when it ends, not with every refresh (aria-live)", async () => {
    render(<WallboardPage />);
    await flush();
    const live = screen.getByTestId("wallboard-live");
    expect(live).toHaveAttribute("aria-live", "polite");
    expect(live).toHaveTextContent("");                                              // the first load says nothing
    expect(screen.getByTestId("wallboard-freshness")).not.toHaveAttribute("aria-live");   // the status line that changes every 20 s is no live region
    expect(screen.getByTestId("wallboard-freshness").closest("[aria-live]")).toBeNull();
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });             // three normal refreshes
    expect(live).toHaveTextContent("");
    fail();
    await act(async () => { await vi.advanceTimersByTimeAsync(120_000); });
    expect(live).toHaveTextContent("wallboard.stale");
    dashboardAnswer = () => Promise.resolve(summary);
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });
    expect(live).toHaveTextContent("wallboard.recovered");
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });             // more good refreshes: the text stays, nothing is rewritten
    expect(live).toHaveTextContent("wallboard.recovered");
  });
});

describe("a read that does not answer", () => {
  it("is cancelled after 15 seconds and counts as failed: the numbers stay, the chain of reads goes on with a longer pause, the banner comes after about a minute", async () => {
    const signals: AbortSignal[] = [];
    let hang = false;
    calls.dashboard = vi.fn((options?: unknown) => { const signal = (options as RequestInit | undefined)?.signal; if (signal) signals.push(signal); });
    dashboardAnswer = () => (hang ? new Promise(() => {}) : Promise.resolve(summary));   // a backend that takes the request and never answers
    render(<WallboardPage />);
    await flush();
    expect(signals).toHaveLength(1);
    expect(signals[0].aborted).toBe(false);
    hang = true;
    await act(async () => { await vi.advanceTimersByTimeAsync(20_000); });            // read 2 starts and hangs
    expect(signals).toHaveLength(2);
    expect(signals[1].aborted).toBe(false);
    await act(async () => { await vi.advanceTimersByTimeAsync(14_000); });
    expect(signals[1].aborted).toBe(false);
    await act(async () => { await vi.advanceTimersByTimeAsync(1_500); });
    expect(signals[1].aborted).toBe(true);                                             // cancelled after 15 s
    expect(screen.getByRole("region", { name: "wallboard.fleet.title" })).toHaveTextContent("fw-down");   // numbers stay
    await act(async () => { await vi.advanceTimersByTimeAsync(40_000); });            // the pause after one failure (40 s), then the next try
    expect(signals.length).toBeGreaterThanOrEqual(3);
    expect(replace).not.toHaveBeenCalled();
    hang = false;
    await act(async () => { await vi.advanceTimersByTimeAsync(120_000); });
    expect(screen.queryByTestId("wallboard-stale")).toBeNull();                       // it heals as it does after an error 500
  });
});
