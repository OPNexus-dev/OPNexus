import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";

// The report pages (1.47, A-8): the schedules page lists what is planned and says why a report was not sent, the dialog offers only what the account may plan, and the two
// print views come from the data of their own pages. An account without the right sees the lock and nothing is asked of the server.
const m = vi.hoisted(() => ({
  me: vi.fn(), listReportSchedules: vi.fn(), createReportSchedule: vi.fn(), updateReportSchedule: vi.fn(), deleteReportSchedule: vi.fn(), sendReportNow: vi.fn(),
  getBaselines: vi.fn(), ruleLifecycleReport: vi.fn(), ruleLifecycleCsv: vi.fn(), getGovernance: vi.fn(),
}));
const ui = vi.hoisted(() => ({ confirmAnswer: true, asked: [] as string[], shown: [] as [string, string | undefined][] }));
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", setLanguage: () => {},
  errorMessage: (e: unknown, fallback?: string) => `err:${(e as { code?: string }).code ?? fallback ?? "?"}`,
}));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn() }), usePathname: () => "/reports" }));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => (text: string) => { ui.asked.push(text); return Promise.resolve(ui.confirmAnswer); } }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: (message: string, tone?: string) => ui.shown.push([message, tone]) }) }));

import SchedulesPage from "../page";
import RecertificationPage from "../recertification/page";
import BaselinesReportPage from "../baselines/page";
import { ReportsDueCard } from "@/components/dashboard/ReportsDueCard";
import { ApiError } from "@/lib/api";
import { ReportSchedule, ReportSchedules } from "@/lib/reports";
import { forgetPermissions } from "@/lib/usePermissions";

const schedule = (over: Partial<ReportSchedule> = {}): ReportSchedule => ({
  id: "s1", name: "Weekly changes", kind: "changes", cadence: "weekly", weekday: 0, day_of_month: null, hour_utc: 6, recipients: ["ops@example.com"], language: "en",
  group_id: null, group_name: null, enabled: true, planned_by: "alice", next_run_at: "2026-12-21T06:00:00+00:00", last_run_at: null, last_status: null, last_reason: null, version: "v1", ...over,
});
const options = (over: Partial<ReportSchedules> = {}): ReportSchedules => ({
  items: [schedule()],
  kinds: [
    { kind: "changes", right: "audit.read", allowed: true }, { kind: "security", right: "security.read", allowed: true },
    { kind: "recertification", right: "policy.read", allowed: false }, { kind: "baselines", right: "backups.read", allowed: true },
  ],
  smtp_configured: true, known_recipients: ["ops@example.com", "sec@example.org"], may_enter_recipients: false, groups: [], max_schedules: 50, max_recipients: 10, ...over,
});
/** The first two actions of a row are buttons, the rest sits in the menu: open it and click the entry. */
function inMenu(label: string) {
  fireEvent.click(screen.getByRole("button", { name: "common.moreActions" }));
  fireEvent.click(screen.getByRole("menuitem", { name: new RegExp(label) }));
}
const held = (permissions: string[]) => m.me.mockResolvedValue({ authenticated: true, role: "custom", permissions, read_only: false });

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  ui.confirmAnswer = true; ui.asked.length = 0; ui.shown.length = 0;
  forgetPermissions(); setViewport(1440);
  held(["reports.read", "reports.plan", "audit.read", "security.read", "backups.read", "policy.read"]);
  m.listReportSchedules.mockResolvedValue(options());
  m.getGovernance.mockResolvedValue({ rule_lifecycle_enabled: true });
});

describe("the schedules page", () => {
  it("lists what is planned with the rhythm, the recipients and the next send, and offers the other report pages", async () => {
    render(<SchedulesPage />);
    const table = await screen.findByRole("table", { name: "reports.table.label" });
    const row = within(table).getAllByRole("row")[1];
    expect(within(row).getByText("Weekly changes")).toBeInTheDocument();
    expect(within(row).getByText(/reports.rhythm.weekly/)).toHaveTextContent("Monday");
    expect(within(row).getByText("ops@example.com")).toBeInTheDocument();
    expect(within(row).getByText("reports.neverSent")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "reports.subnav.recertification" })).toHaveAttribute("href", "/reports/recertification");
    expect(screen.getByRole("link", { name: "reports.subnav.baselines" })).toHaveAttribute("href", "/reports/baselines");
  });

  it("says why a report was skipped or failed", async () => {
    m.listReportSchedules.mockResolvedValue(options({ items: [
      schedule({ last_status: "skipped", last_reason: "creator_no_permission", last_run_at: "2026-12-14T06:00:00+00:00" }),
      schedule({ id: "s2", name: "Other", last_status: "failed", last_reason: "mystery" }),
    ] }));
    render(<SchedulesPage />);
    expect(await screen.findByText("reports.reason.creator_no_permission")).toBeInTheDocument();
    expect(screen.getByText("reports.reason.send_failed")).toBeInTheDocument();
    expect(screen.getByText("reports.status.skipped")).toBeInTheDocument();
  });

  it("points to the e-mail settings when no mail is set up and disables sending", async () => {
    m.listReportSchedules.mockResolvedValue(options({ smtp_configured: false }));
    render(<SchedulesPage />);
    expect(await screen.findByText("reports.noSmtpLink")).toHaveAttribute("href", "/settings/notifications");
    // The row action says why it cannot send and leads to the settings instead of being a greyed icon without a reason.
    const send = await screen.findByRole("link", { name: /reports.action.sendNoSmtp/ });
    expect(send).toHaveAttribute("href", "/settings/notifications");
    expect(screen.queryByRole("button", { name: /reports.action.send$/ })).toBeNull();
  });

  it("locks the New button and the row actions for an account that may only read", async () => {
    held(["reports.read"]);
    render(<SchedulesPage />);
    const table = await screen.findByRole("table", { name: "reports.table.label" });
    expect(screen.getByRole("button", { name: /reports.new/ })).toBeDisabled();
    expect(within(table).queryByRole("button", { name: /reports.action/ })).toBeNull();
  });

  it("shows the lock and asks nothing without the right to read the schedules", async () => {
    held(["audit.read"]);
    render(<SchedulesPage />);
    await waitFor(() => expect(screen.getByRole("note")).toHaveTextContent("reports.noPermission.schedules"));
    expect(m.listReportSchedules).not.toHaveBeenCalled();
  });

  it("sends a report after the confirmation and reports the outcome", async () => {
    m.sendReportNow.mockResolvedValue({ ...schedule(), outcome: "sent" });
    render(<SchedulesPage />);
    await screen.findByRole("table", { name: "reports.table.label" });
    fireEvent.click(screen.getByRole("button", { name: /reports.action.send/ }));
    await waitFor(() => expect(m.sendReportNow).toHaveBeenCalledWith("s1"));
    expect(ui.asked[0]).toContain("Weekly changes");
    await waitFor(() => expect(ui.shown).toContainEqual(["reports.sendResult.sent", "success"]));
  });

  it("does not send when the confirmation is declined, and does not delete either", async () => {
    ui.confirmAnswer = false;
    render(<SchedulesPage />);
    await screen.findByRole("table", { name: "reports.table.label" });
    fireEvent.click(screen.getByRole("button", { name: /reports.action.send/ }));
    await waitFor(() => expect(ui.asked).toHaveLength(1));
    inMenu("reports.action.delete");
    await waitFor(() => expect(ui.asked).toHaveLength(2));
    expect(m.sendReportNow).not.toHaveBeenCalled();
    expect(m.deleteReportSchedule).not.toHaveBeenCalled();
  });

  it("switches a report off with the version it saw", async () => {
    m.updateReportSchedule.mockResolvedValue(schedule({ enabled: false }));
    render(<SchedulesPage />);
    await screen.findByRole("table", { name: "reports.table.label" });
    inMenu("reports.action.switchOff");
    await waitFor(() => expect(m.updateReportSchedule).toHaveBeenCalledWith("s1", expect.objectContaining({ enabled: false, expected_version: "v1" })));
  });

  it("shows the message of a refusal when sending fails", async () => {
    m.sendReportNow.mockRejectedValue(new ApiError(409, "busy", "REPORT_BUSY"));
    render(<SchedulesPage />);
    await screen.findByRole("table", { name: "reports.table.label" });
    fireEvent.click(screen.getByRole("button", { name: /reports.action.send/ }));
    expect(await screen.findByRole("alert")).toHaveTextContent("err:REPORT_BUSY");
  });
});

describe("the dialog", () => {
  it("lets an account without settings.write pick known recipients only, and locks a kind it may not read", async () => {
    m.createReportSchedule.mockResolvedValue(schedule());
    render(<SchedulesPage />);
    await screen.findByRole("table", { name: "reports.table.label" });
    fireEvent.click(screen.getByRole("button", { name: /reports.new/ }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).queryByLabelText("reports.form.recipients")).toBeNull();
    expect(within(dialog).getAllByRole("checkbox").length).toBeGreaterThanOrEqual(3);   // two known recipients and "switched on"
    expect(within(dialog).getByRole("option", { name: /reports.kind.recertification.*reports.form.kindLocked/ })).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText("reports.form.name"), { target: { value: "Monthly" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "reports.form.save" }));
    await waitFor(() => expect(m.createReportSchedule).toHaveBeenCalledWith(expect.objectContaining({ name: "Monthly", kind: "changes", recipients: ["ops@example.com"] })));
  });

  it("lets an account with settings.write type any address and pick a device group", async () => {
    m.listReportSchedules.mockResolvedValue(options({ may_enter_recipients: true, groups: [{ id: "g1", name: "Branch" }] }));
    m.createReportSchedule.mockResolvedValue(schedule());
    render(<SchedulesPage />);
    await screen.findByRole("table", { name: "reports.table.label" });
    fireEvent.click(screen.getByRole("button", { name: /reports.new/ }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.change(within(dialog).getByLabelText("reports.form.name"), { target: { value: "Branch report" } });
    fireEvent.change(within(dialog).getByLabelText("reports.form.recipients"), { target: { value: "New@Example.org, other@example.org" } });
    fireEvent.change(within(dialog).getByLabelText("reports.form.group"), { target: { value: "g1" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "reports.form.save" }));
    await waitFor(() => expect(m.createReportSchedule).toHaveBeenCalledWith(expect.objectContaining({ recipients: ["new@example.org", "other@example.org"], group_id: "g1" })));
  });

  it("keeps Save disabled without a name or a recipient and shows a refusal of the server", async () => {
    m.listReportSchedules.mockResolvedValue(options({ may_enter_recipients: true }));
    m.createReportSchedule.mockRejectedValue(new ApiError(403, "no", "REPORT_RECIPIENT_NOT_ALLOWED"));
    render(<SchedulesPage />);
    await screen.findByRole("table", { name: "reports.table.label" });
    fireEvent.click(screen.getByRole("button", { name: /reports.new/ }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("button", { name: "reports.form.save" })).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText("reports.form.name"), { target: { value: "x" } });
    fireEvent.change(within(dialog).getByLabelText("reports.form.recipients"), { target: { value: "a@example.com" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "reports.form.save" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("err:REPORT_RECIPIENT_NOT_ALLOWED");
  });

  it("shows the weekday field only for a weekly report and the day of the month only for a monthly one", async () => {
    render(<SchedulesPage />);
    await screen.findByRole("table", { name: "reports.table.label" });
    fireEvent.click(screen.getByRole("button", { name: /reports.new/ }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByLabelText("reports.form.weekday")).toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText("reports.form.cadence"), { target: { value: "monthly" } });
    expect(within(dialog).queryByLabelText("reports.form.weekday")).toBeNull();
    expect(within(dialog).getByLabelText("reports.form.dayOfMonth")).toBeInTheDocument();
  });
});

describe("the recertification print view", () => {
  const report = { filter: "review_due", generated_at: "2026-12-19T01:00:00+00:00", total: 1, counts: { review_due: 1, review_overdue: 1, expiring: 0, expired: 0, problem: 0, no_owner: 0, all: 3 },
    items: [{ rule_id: "r1", description: "Allow web", interface: "lan", action: "pass", enabled: true, targets: ["fw-a"], owner: "bob", ticket: "T-1", review_on: "2026-12-01", reviewed_at: null,
      reviewed_by: null, expires_at: null, auto_disable: false, expiry_state: "none", reason: null, review_state: "overdue", expiring: false, expired: false, updated_at: null }] };
  it("loads the chosen filter and prints from the button", async () => {
    m.ruleLifecycleReport.mockResolvedValue(report);
    const print = vi.spyOn(window, "print").mockImplementation(() => {});
    render(<RecertificationPage />);
    await waitFor(() => expect(m.ruleLifecycleReport).toHaveBeenCalledWith("review_due"));
    expect(await screen.findByText("Allow web")).toBeInTheDocument();
    fireEvent.change(await screen.findByLabelText("reports.recertification.filterLabel"), { target: { value: "expired" } });
    await waitFor(() => expect(m.ruleLifecycleReport).toHaveBeenCalledWith("expired"));
    fireEvent.click(screen.getByRole("button", { name: /reports.print.button/ }));
    expect(print).toHaveBeenCalled();
    print.mockRestore();
  });

  it("says so when the rule lifecycle is switched off, and does not even ask for the report (the browser would log the refusal as an error)", async () => {
    m.getGovernance.mockResolvedValue({ rule_lifecycle_enabled: false });
    render(<RecertificationPage />);
    expect(await screen.findByText("reports.recertification.off")).toBeInTheDocument();
    expect(m.ruleLifecycleReport).not.toHaveBeenCalled();
  });

  it("still says so when the settings cannot be read and the report itself answers that it is off", async () => {
    m.getGovernance.mockRejectedValue(new ApiError(403, "no", "PERMISSION_MISSING"));
    m.ruleLifecycleReport.mockRejectedValue(new ApiError(409, "off", "RULE_LIFECYCLE_DISABLED"));
    render(<RecertificationPage />);
    expect(await screen.findByText("reports.recertification.off")).toBeInTheDocument();
  });

  it("is locked without the right to read the rules and asks nothing", async () => {
    held(["reports.read"]);
    render(<RecertificationPage />);
    await waitFor(() => expect(screen.getByRole("note")).toHaveTextContent("reports.noPermission.recertification"));
    expect(m.ruleLifecycleReport).not.toHaveBeenCalled();
  });
});

describe("the baseline print view", () => {
  it("lists one row per firewall with the counts of the fleet", async () => {
    m.getBaselines.mockResolvedValue({
      alarm_level: "medium", counts: { high: 1, medium: 0, low: 0, clean: 1, no_baseline: 0, error: 0, other: 0 },
      hosts: [{ host_id: "h1", name: "fw-a", cluster_name: null, enabled: true, state: "clean", severity: null, sections: [], compared_at: "2026-12-19T01:00:00+00:00",
        baseline: { approved_by: "alice", approved_at: "2026-12-01T00:00:00+00:00" } }],
    });
    render(<BaselinesReportPage />);
    expect(await screen.findByText("fw-a")).toBeInTheDocument();
    expect(screen.getByText(/reports.baselines.summary/)).toHaveTextContent('"high":1');
    expect(screen.getByText("alice")).toBeInTheDocument();
  });

  it("is locked without the right to read backups", async () => {
    held(["reports.read"]);
    render(<BaselinesReportPage />);
    await waitFor(() => expect(screen.getByRole("note")).toHaveTextContent("reports.noPermission.baselines"));
    expect(m.getBaselines).not.toHaveBeenCalled();
  });
});

describe("the dashboard card", () => {
  const summary = vi.fn();
  beforeEach(() => { summary.mockReset(); (m as Record<string, unknown>).getReportSummary = summary; });
  it("shows the schedules that did not send, with the reason, and the next ones", async () => {
    summary.mockResolvedValue({ total: 2, enabled: 2, problems: 1,
      next: [{ id: "s1", name: "Weekly changes", kind: "changes", next_run_at: "2026-12-21T06:00:00+00:00", last_status: null, last_reason: null }],
      problem_items: [{ id: "s2", name: "Broken", kind: "security", next_run_at: "2026-12-22T06:00:00+00:00", last_status: "skipped", last_reason: "creator_no_permission" }] });
    await act(async () => { render(<ReportsDueCard />); });
    expect(await screen.findByText("Broken")).toBeInTheDocument();
    expect(screen.getByText("reports.reason.creator_no_permission")).toBeInTheDocument();
    expect(screen.getByText("Weekly changes")).toBeInTheDocument();
  });

  it("says that nothing is planned, and that everything is off", async () => {
    summary.mockResolvedValue({ total: 0, enabled: 0, problems: 0, next: [], problem_items: [] });
    const { unmount } = render(<ReportsDueCard />);
    expect(await screen.findByText("dashboard.reports.none")).toBeInTheDocument();
    unmount();
    summary.mockResolvedValue({ total: 1, enabled: 0, problems: 0, next: [], problem_items: [] });
    render(<ReportsDueCard />);
    expect(await screen.findByText("dashboard.reports.allOff")).toBeInTheDocument();
  });
});
