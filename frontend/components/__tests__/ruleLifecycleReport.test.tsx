import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";

// R22-4: the tab "Lifecycle" of the rules page, the report "recertification due" (B7).
const m = vi.hoisted(() => ({ ruleLifecycleReport: vi.fn(), ruleLifecycleCsv: vi.fn(), recertifyRule: vi.fn(), retryRuleExpiry: vi.fn(), getRuleLifecycle: vi.fn() }));
const held = vi.hoisted(() => ({ set: new Set<string>() }));
const answers = vi.hoisted(() => ({ confirm: true, asked: [] as string[] }));
const shown: string[] = [];
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", setLanguage: () => {},
  errorMessage: (e: unknown) => `err:${(e as { code?: string }).code ?? (e as Error).message}`,
}));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/lib/usePermissions", () => ({ useCan: (p: string) => held.set.has(p), useHolds: (p: string) => held.set.has(p), forgetPermissions: () => {} }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: (message: string) => shown.push(message) }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => (text: string) => { answers.asked.push(text); return Promise.resolve(answers.confirm); } }));

import type { LifecycleFilter, LifecycleReport, LifecycleReportItem } from "@/lib/api";
import { RuleLifecycleReport } from "@/components/RuleLifecycleReport";

const config = { reviewIntervalDays: 365, reviewWarnDays: 14, expiryWarnDays: 7 };
const item = (id: string, name: string, over: Partial<LifecycleReportItem> = {}): LifecycleReportItem => ({
  rule_id: id, description: name, interface: "lan", action: "pass", enabled: true, targets: ["fw1"], owner: null, ticket: null, review_on: null, reviewed_at: null, reviewed_by: null,
  expires_at: null, auto_disable: false, expiry_state: "none", reason: null, review_state: "none", expiring: false, expired: false, updated_at: null, ...over,
});
const ITEMS = [
  item("a", "Alpha", { owner: "net-team", ticket: "CHG-1", review_on: "2026-11-01", review_state: "overdue", reviewed_at: "2026-01-01T10:00:00Z", reviewed_by: "olivia" }),
  item("b", "Bravo", { owner: "dev", review_on: "2026-12-10", review_state: "due", expires_at: "2026-12-08T10:00:00Z", auto_disable: true, expiry_state: "scheduled", expiring: true }),
  item("c", "Charlie", { expires_at: "2026-12-01T10:00:00Z", auto_disable: true, expiry_state: "failed", reason: "management_path", expired: true, updated_at: "2026-12-01T10:00:00Z" }),
  item("d", "Delta", { owner: "ops", review_on: "2027-09-01", review_state: "ok" }),
];
const COUNTS = { all: 4, review_due: 2, review_overdue: 1, expiring: 1, expired: 1, problem: 1, no_owner: 2 };
const reportFor = (filter: LifecycleFilter, items = ITEMS): LifecycleReport => ({ filter, generated_at: "2026-12-05T10:00:00Z", total: items.length, counts: COUNTS, items });

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  m.ruleLifecycleReport.mockImplementation((filter: LifecycleFilter) => Promise.resolve(reportFor(filter)));
  held.set = new Set(["policy.read", "policy.write", "policy.deploy", "policy.recertify"]);
  answers.confirm = true; answers.asked = []; shown.length = 0;
  setViewport(1440);
});

const open = async () => { render(<RuleLifecycleReport config={config} />); await screen.findByText("Alpha"); };
const rowOf = (name: string) => screen.getByText(name).closest("[data-row-id]") as HTMLElement;

describe("the report", () => {
  it("asks for all rules first and shows one line per rule with owner, review date, expiry and state", async () => {
    await open();
    expect(m.ruleLifecycleReport).toHaveBeenCalledWith("all");
    expect(screen.getAllByRole("row")).toHaveLength(5);       // header + 4
    const alpha = rowOf("Alpha");
    expect(within(alpha).getByText("net-team")).toBeInTheDocument();
    expect(within(alpha).getByText("CHG-1")).toBeInTheDocument();
    expect(within(alpha).getByText("ruleLifecycle.report.review.overdue")).toBeInTheDocument();
    expect(within(alpha).getByText("olivia")).toBeInTheDocument();
    const bravo = rowOf("Bravo");
    expect(within(bravo).getByText("ruleLifecycle.report.automatic")).toBeInTheDocument();
    expect(within(bravo).getByText("ruleLifecycle.state.scheduled")).toBeInTheDocument();
    const charlie = rowOf("Charlie");
    expect(within(charlie).getByText("ruleLifecycle.state.failed")).toBeInTheDocument();
    expect(within(charlie).getByText(/ruleLifecycle\.reason\.management_path/)).toBeInTheDocument();
    expect(within(rowOf("Delta")).queryByText(/ruleLifecycle\.report\.review\./)).toBeNull();
  });

  it("a counter per filter: chips and the numbers in the filter list", async () => {
    await open();
    expect(screen.getByRole("button", { name: /^2\s*ruleLifecycle\.chip\.review_due/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^1\s*ruleLifecycle\.chip\.expiring/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^1\s*ruleLifecycle\.chip\.problem/ })).toBeInTheDocument();
    const select = screen.getByLabelText("ruleLifecycle.report.filterLabel") as HTMLSelectElement;
    const labels = Array.from(select.options).map((o) => o.textContent);
    expect(labels).toEqual([
      "ruleLifecycle.report.filter.all (4)", "ruleLifecycle.report.filter.review_due (2)", "ruleLifecycle.report.filter.review_overdue (1)", "ruleLifecycle.report.filter.expiring (1)",
      "ruleLifecycle.report.filter.expired (1)", "ruleLifecycle.report.filter.problem (1)", "ruleLifecycle.report.filter.no_owner (2)",
    ]);
  });

  it("a chip asks the server for that filter, and the same chip again shows everything", async () => {
    m.ruleLifecycleReport.mockImplementation((filter: LifecycleFilter) => Promise.resolve(reportFor(filter, filter === "problem" ? [ITEMS[2]] : ITEMS)));
    await open();
    fireEvent.click(screen.getByRole("button", { name: /ruleLifecycle\.chip\.problem/ }));
    await waitFor(() => expect(m.ruleLifecycleReport).toHaveBeenLastCalledWith("problem"));
    await waitFor(() => expect(screen.queryByText("Alpha")).toBeNull());
    expect(screen.getByText("Charlie")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /ruleLifecycle\.chip\.problem/ })).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByRole("button", { name: /^1\s*ruleLifecycle\.chip\.review_due|^2\s*ruleLifecycle\.chip\.review_due/ })).toBeInTheDocument();      // the counters stay those of all rules
    fireEvent.click(screen.getByRole("button", { name: /ruleLifecycle\.chip\.problem/ }));
    await waitFor(() => expect(m.ruleLifecycleReport).toHaveBeenLastCalledWith("all"));
    await screen.findByText("Alpha");
  });

  it("the filter list asks for the chosen filter", async () => {
    await open();
    fireEvent.change(screen.getByLabelText("ruleLifecycle.report.filterLabel"), { target: { value: "no_owner" } });
    await waitFor(() => expect(m.ruleLifecycleReport).toHaveBeenLastCalledWith("no_owner"));
  });

  it("the search narrows by rule, owner and ticket without another request", async () => {
    await open();
    const calls = m.ruleLifecycleReport.mock.calls.length;
    fireEvent.change(screen.getByLabelText("ruleLifecycle.report.searchLabel"), { target: { value: "chg-1" } });
    expect(screen.queryByText("Bravo")).toBeNull();
    expect(screen.getByText("Alpha")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("ruleLifecycle.report.searchLabel"), { target: { value: "ops" } });
    expect(screen.getByText("Delta")).toBeInTheDocument();
    expect(m.ruleLifecycleReport.mock.calls.length).toBe(calls);
  });

  it("an empty report says so; a filter without a hit offers the way back", async () => {
    m.ruleLifecycleReport.mockImplementation((filter: LifecycleFilter) => Promise.resolve(reportFor(filter, [])));
    render(<RuleLifecycleReport config={config} />);
    expect(await screen.findByText("ruleLifecycle.report.none")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("ruleLifecycle.report.filterLabel"), { target: { value: "expired" } });
    expect(await screen.findByText("ruleLifecycle.report.noMatch")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "rules.resetSelection" })).toBeInTheDocument();
  });

  it("a failed load is a message", async () => {
    m.ruleLifecycleReport.mockRejectedValue(Object.assign(new Error("x"), { status: 409, code: "RULE_LIFECYCLE_DISABLED" }));
    render(<RuleLifecycleReport config={config} />);
    expect(await screen.findByText("err:RULE_LIFECYCLE_DISABLED")).toBeInTheDocument();
  });

  it("a slow answer for an old filter does not overwrite the newer one", async () => {
    let releaseOld: (r: LifecycleReport) => void = () => {};
    m.ruleLifecycleReport.mockImplementationOnce(() => Promise.resolve(reportFor("all")));
    await open();
    m.ruleLifecycleReport.mockImplementationOnce(() => new Promise<LifecycleReport>((resolve) => { releaseOld = resolve; }));
    fireEvent.change(screen.getByLabelText("ruleLifecycle.report.filterLabel"), { target: { value: "expired" } });
    m.ruleLifecycleReport.mockImplementationOnce(() => Promise.resolve(reportFor("problem", [ITEMS[2]])));
    fireEvent.change(screen.getByLabelText("ruleLifecycle.report.filterLabel"), { target: { value: "problem" } });
    await waitFor(() => expect(screen.queryByText("Alpha")).toBeNull());
    releaseOld(reportFor("expired", [ITEMS[0]]));
    await new Promise((r) => setTimeout(r, 30));
    expect(screen.queryByText("Alpha")).toBeNull();
    expect(screen.getByText("Charlie")).toBeInTheDocument();
  });
});

describe("CSV", () => {
  it("downloads what the server builds for the current filter", async () => {
    const created: Blob[] = [];
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    (URL as unknown as { createObjectURL: (b: Blob) => string }).createObjectURL = (b) => { created.push(b); return "blob:x"; };
    (URL as unknown as { revokeObjectURL: () => void }).revokeObjectURL = () => {};
    m.ruleLifecycleCsv.mockResolvedValue({ blob: new Blob(["a"]), filename: "opnexus-rule-lifecycle.csv" });
    await open();
    fireEvent.change(screen.getByLabelText("ruleLifecycle.report.filterLabel"), { target: { value: "review_due" } });
    await waitFor(() => expect(m.ruleLifecycleReport).toHaveBeenLastCalledWith("review_due"));
    fireEvent.click(screen.getByRole("button", { name: /ruleLifecycle\.report\.csv/ }));
    await waitFor(() => expect(m.ruleLifecycleCsv).toHaveBeenCalledWith("review_due"));
    await waitFor(() => expect(click).toHaveBeenCalled());
    expect(created).toHaveLength(1);
    click.mockRestore();
  });
  it("a failure is reported", async () => {
    m.ruleLifecycleCsv.mockRejectedValue(new Error("boom"));
    await open();
    fireEvent.click(screen.getByRole("button", { name: /ruleLifecycle\.report\.csv/ }));
    expect(await screen.findByText("err:boom")).toBeInTheDocument();
  });
});

describe("mark as reviewed", () => {
  it("one rule: asks with the name and the interval, sends the call, loads the report again", async () => {
    m.recertifyRule.mockResolvedValue({});
    await open();
    const before = m.ruleLifecycleReport.mock.calls.length;
    fireEvent.click(within(rowOf("Alpha")).getByRole("button", { name: "ruleLifecycle.rowAction.recertify" }));
    await waitFor(() => expect(m.recertifyRule).toHaveBeenCalledWith("a"));
    expect(answers.asked[0]).toContain("Alpha");
    expect(answers.asked[0]).toContain("365");
    await waitFor(() => expect(m.ruleLifecycleReport.mock.calls.length).toBeGreaterThan(before));
  });
  it("answering no sends nothing", async () => {
    answers.confirm = false;
    await open();
    fireEvent.click(within(rowOf("Alpha")).getByRole("button", { name: "ruleLifecycle.rowAction.recertify" }));
    await waitFor(() => expect(answers.asked).toHaveLength(1));
    expect(m.recertifyRule).not.toHaveBeenCalled();
  });
  it("a selection: one call per rule, a failure does not stop the others and is named", async () => {
    m.recertifyRule.mockImplementation((id: string) => (id === "b" ? Promise.reject(Object.assign(new Error("x"), { code: "PERMISSION_MISSING" })) : Promise.resolve({})));
    await open();
    fireEvent.click(screen.getByRole("checkbox", { name: /rules\.bulk\.selectRule.*Alpha/ }));
    fireEvent.click(screen.getByRole("checkbox", { name: /rules\.bulk\.selectRule.*Bravo/ }));
    fireEvent.click(screen.getByRole("checkbox", { name: /rules\.bulk\.selectRule.*Delta/ }));
    fireEvent.click(screen.getByRole("button", { name: /ruleLifecycle\.bulk\.recertify.*3/ }));
    await waitFor(() => expect(m.recertifyRule).toHaveBeenCalledTimes(3));
    expect(m.recertifyRule.mock.calls.map((c) => c[0])).toEqual(["a", "b", "d"]);
    expect(await screen.findByText(/ruleLifecycle\.bulk\.failedSome.*Bravo.*err:PERMISSION_MISSING/)).toBeInTheDocument();
    expect(shown.some((s) => s.includes("ruleLifecycle.bulk.done") && s.includes("2"))).toBe(true);
  });
  it("without policy.recertify there is neither a selection nor a row action", async () => {
    held.set = new Set(["policy.read", "policy.write", "policy.deploy"]);
    await open();
    expect(screen.queryByRole("checkbox")).toBeNull();
    expect(screen.queryByRole("button", { name: "ruleLifecycle.rowAction.recertify" })).toBeNull();
    // the report itself is still there
    expect(screen.getByText("Alpha")).toBeInTheDocument();
  });
});

describe("rows", () => {
  it("'try again' only for a failed or skipped automatic expiry", async () => {
    m.retryRuleExpiry.mockResolvedValue({});
    await open();
    for (const name of ["Alpha", "Bravo", "Delta"]) expect(rowOf(name).querySelector('button[aria-haspopup="menu"]')).toBeNull();      // nothing beyond the two buttons
    // open and recertify are the two buttons of the row; "try again" is in the menu
    fireEvent.click(rowOf("Charlie").querySelector('button[aria-haspopup="menu"]') as HTMLElement);
    fireEvent.click(await screen.findByRole("menuitem", { name: "ruleLifecycle.retry" }));
    await waitFor(() => expect(m.retryRuleExpiry).toHaveBeenCalledWith("c"));
  });
  it("a row opens the lifecycle dialog of that rule", async () => {
    m.getRuleLifecycle.mockResolvedValue({ rule_id: "a", owner: "net-team", ticket: null, review_on: null, reviewed_at: null, reviewed_by: null, expires_at: null, auto_disable: false, expiry_state: "none", expiry_next_try: null, expiry_detail: null, updated_at: "2026-12-01T00:00:00Z", updated_by: "o" });
    await open();
    fireEvent.click(within(rowOf("Alpha")).getByRole("button", { name: "ruleLifecycle.rowAction.open" }));
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
    expect(m.getRuleLifecycle).toHaveBeenCalledWith("a");
    await screen.findByDisplayValue("net-team");
  });
});

describe("on a phone", () => {
  it("one card per rule with the important fields, the rest behind 'details', and the actions on the card", async () => {
    setViewport(390, { coarse: true });
    render(<RuleLifecycleReport config={config} />);
    await screen.findByText("Alpha");
    expect(screen.queryByRole("table")).toBeNull();
    const card = rowOf("Alpha");
    expect(within(card).getByText("net-team")).toBeInTheDocument();                    // high: owner
    expect(within(card).getByText("ruleLifecycle.report.review.overdue")).toBeInTheDocument();
    expect(within(card).queryByText("CHG-1")).toBeNull();                               // medium: behind details
    fireEvent.click(within(card).getByRole("button", { name: "common.showDetails" }));
    expect(within(card).getByText("CHG-1")).toBeInTheDocument();
    expect(within(card).getByRole("button", { name: "ruleLifecycle.rowAction.open" })).toBeInTheDocument();
  });
});
