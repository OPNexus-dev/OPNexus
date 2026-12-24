import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";

// The baseline pages (1.47, A-5): the overview and the page of one firewall come from the stored state; what an account may not read is not requested, what
// it may not use is locked with the reason, a secret is never shown, and a note is needed while the firewall deviates.
const m = vi.hoisted(() => ({
  me: vi.fn(), getBaselines: vi.fn(), getBaselineHistory: vi.fn(), getHostBaseline: vi.fn(), getHostBaselineDiff: vi.fn(), setHostBaseline: vi.fn(),
  endHostBaseline: vi.fn(), compareHostBaseline: vi.fn(), triggerHostBackup: vi.fn(), listHostBackups: vi.fn(), getBaselineFixPlan: vi.fn(),
}));
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", setLanguage: () => {},
  errorMessage: (e: unknown, fallback?: string) => `err:${(e as { code?: string }).code ?? fallback ?? "?"}`,
}));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn() }), useParams: () => ({ hostId: "h1" }), usePathname: () => "/baselines" }));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/components/RestoreWizard", () => ({ RestoreWizard: ({ backupId }: { backupId: string }) => <div data-testid="restore-wizard">{backupId}</div> }));

import OverviewPage from "../page";
import HostPage from "../[hostId]/page";
import HistoryPage from "../history/page";
import { HostBaselineLink } from "@/components/baselines/HostBaselineLink";
import { BaselineDetail, BaselineDiff, BaselineHostRow, BaselineOverview, DiffEntry, StoredSection } from "@/lib/baselines";
import { forgetPermissions } from "@/lib/usePermissions";

const MARK = "‹0123456789ab›";
const baseline = { id: "b1", snapshot_id: "20261201T000000000000.xml", sha256: "abc", approved_by: "alice", approved_at: "2026-12-01T00:00:00+00:00", note: "first", active: true, deactivated_at: null, deactivated_by: null };
const stored = (area: string, severity: StoredSection["severity"], over: Partial<StoredSection> = {}): StoredSection => ({
  area, severity, changed: 1, added: 0, removed: 0, reordered: 0, rekeyed: 0, suppressed: 0, truncated: false, expected: 0, paths: [], ...over,
});
const state = (over: Record<string, unknown> = {}) => ({
  state: "drift", code: null, severity: "high", alarm: true, generation: 1, compared_at: "2026-12-19T01:00:00+00:00", compared_snapshot_id: "20261219T010000000000.xml",
  sections: [stored("rules", "high"), stored("aliases", "medium"), stored("system", "low", { changed: 0, suppressed: 3 })], unknown_count: 0, sync_source: null, partner_name: null, duration_ms: 12, ...over,
});
const row = (over: Partial<BaselineHostRow> = {}): BaselineHostRow => ({
  host_id: "h1", name: "fw-a", cluster_name: "ha-1", enabled: true, baseline, marks: null, ...state(), ...over,
} as BaselineHostRow);
const overview = (hosts: BaselineHostRow[]): BaselineOverview => ({
  alarm_level: "medium", counts: { high: 1, medium: 0, low: 0, clean: 1, no_baseline: 1, error: 0, other: 0 }, hosts,
});
const detail = (over: Partial<BaselineDetail> = {}): BaselineDetail => ({
  host_id: "h1", name: "fw-a", cluster_name: "ha-1", enabled: true, alarm_level: "medium", baseline, state: state(), history: [baseline], marks: null, ...over,
} as BaselineDetail);
const entry = (id: string, path: string, over: Partial<DiffEntry> = {}): DiffEntry => ({ id, path, severity: "high", reason: "area_rules", ...over });
const diff = (over: Partial<BaselineDiff> = {}): BaselineDiff => ({
  host_id: "h1", baseline, snapshot_id: "20261219T010000000000.xml", clean: false, unknown: [], noise_fields: ["persisted_at", "revision"], order: ["system", "rules"],
  sections: {
    rules: { severity: "high", reason: "area_rules", counts: { changed: 1, added: 0, removed: 0, reordered: 0, rekeyed: 0, expected: 0 }, truncated: false, suppressed: 2, values_hidden: false,
      changed: [entry("e1", "OPNsense/Firewall/Filter/rules/rule/action", { before: "pass", after: "block" })], added: [], removed: [], reordered: [], rekeyed: [] },
    users: { severity: "high", reason: "area_users", counts: { changed: 1, added: 0, removed: 0, reordered: 0, rekeyed: 0, expected: 0 }, truncated: false, suppressed: 0, values_hidden: true,
      changed: [entry("e2", "system/user/password", {})], added: [], removed: [], reordered: [], rekeyed: [] },
  },
  ...over,
} as BaselineDiff);

function held(permissions: string[]) { m.me.mockResolvedValue({ authenticated: true, role: "custom", permissions, read_only: false }); }

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  forgetPermissions(); setViewport(1440);
  held(["backups.read", "backups.baseline", "hosts.prepare", "hosts.accounts"]);
  m.getBaselines.mockResolvedValue(overview([row(), row({ host_id: "h2", name: "fw-b", cluster_name: null, state: "clean", severity: null, sections: [], baseline } as Partial<BaselineHostRow>),
    row({ host_id: "h3", name: "fw-c", cluster_name: null, state: "no_baseline", severity: null, sections: [], baseline: null } as Partial<BaselineHostRow>)]));
  m.getHostBaseline.mockResolvedValue(detail());
  m.getHostBaselineDiff.mockResolvedValue(diff());
  m.getBaselineFixPlan.mockResolvedValue({ host_id: "h1", baseline_id: "b1", snapshot_id: "s", entries: [], actions: [], network_actions: [], other: 0, capped: 0, fingerprint: "f", max_actions: 50 });
  m.listHostBackups.mockResolvedValue([{ id: "20261219T010000000000.xml", created_at: "2026-12-19T01:00:00+00:00", size: 5 }, { id: "20261218T010000000000.xml", created_at: "2026-12-18T01:00:00+00:00", size: 5 }]);
});

describe("the overview", () => {
  it("has a row per firewall with the state, the deviating areas as words with their level, and the no-baseline hint", async () => {
    render(<OverviewPage />);
    const table = await screen.findByRole("table", { name: "baselines.table.label" });
    const rows = within(table).getAllByRole("row");
    expect(rows).toHaveLength(4);
    const first = within(rows[1]);
    expect(first.getByText("baselines.state.drift")).toBeInTheDocument();
    expect(first.getByText("baselines.area.rules")).toBeInTheDocument();
    expect(first.getByText("baselines.area.aliases")).toBeInTheDocument();
    expect(first.queryByText("baselines.area.system")).toBeNull();                         // only noise: not an area that deviates
    expect(first.getByText("baselines.level.high")).toBeInTheDocument();
    expect(within(rows[3]).getByText("baselines.state.no_baseline")).toBeInTheDocument();
    expect(screen.getByText(/baselines.noBaselineHint/)).toBeInTheDocument();
    expect(screen.getByRole("navigation", { name: "baselines.subnav.label" })).toBeInTheDocument();
  });

  it("is a list of cards on a phone (a row per firewall, the state, the areas, the date, a link to open it), not a table that cuts its columns off (U4 B7)", async () => {
    setViewport(390);
    render(<OverviewPage />);
    const list = await screen.findByRole("list", { name: "baselines.table.label" });
    expect(screen.queryByRole("table")).toBeNull();
    const cards = Array.from(list.children) as HTMLElement[];      // the rows (the chips of the areas are list items too)
    expect(cards).toHaveLength(3);
    const first = within(cards[0]);
    expect(first.getByText("fw-a")).toBeInTheDocument();
    expect(first.getByText("baselines.state.drift")).toBeInTheDocument();
    expect(first.getByText("baselines.area.rules")).toBeInTheDocument();
    expect(first.getByText("baselines.table.compared")).toBeInTheDocument();
    expect(first.getByRole("link", { name: "baselines.table.open" })).toHaveAttribute("href", "/baselines/h1");
  });

  it("shows that an alarm is open (it showed a dash until somebody acknowledged or muted it)", async () => {
    m.getBaselines.mockResolvedValue(overview([row({ state: "drift", alarm: true, severity: "high" }), row({ host_id: "h2", name: "fw-b", state: "drift", alarm: false, severity: "low" })]));
    render(<OverviewPage />);
    expect(await screen.findAllByText("baselines.marks.open")).toHaveLength(1);
  });

  it("shows the acknowledge and mute marks of the alarm", async () => {
    m.getBaselines.mockResolvedValue(overview([row({ marks: { problem_id: "p", acknowledged_by: "bob", acknowledged_at: "2026-12-19T02:00:00+00:00", muted_until: "2026-12-19T09:00:00+00:00" } })]));
    render(<OverviewPage />);
    expect(await screen.findByText("baselines.marks.acknowledged")).toBeInTheDocument();
    expect(screen.getByText(/baselines.marks.muted/)).toBeInTheDocument();
  });

  it("without backups.read: a lock with the reason and no request", async () => {
    held(["hosts.read"]);
    render(<OverviewPage />);
    expect(await screen.findByRole("note")).toHaveAttribute("data-permission", "backups.read");   // the key is for the log, not the screen (U3b)
    await act(async () => {});
    expect(m.getBaselines).not.toHaveBeenCalled();
  });
});

describe("the page of one firewall", () => {
  it("shows the baseline, the areas worst first with their counts and the noise counter, and the earlier baselines", async () => {
    render(<HostPage />);
    expect(await screen.findByText("20261201T000000000000.xml")).toBeInTheDocument();
    const areas = await screen.findAllByRole("button", { expanded: false });
    expect(areas.some((b) => /baselines.area.rules/.test(b.textContent ?? ""))).toBe(true);
    expect(screen.getByText(/baselines.sections.noise/)).toBeInTheDocument();
    expect(screen.getByText("baselines.history.cardTitle")).toBeInTheDocument();
    expect(m.getHostBaselineDiff).toHaveBeenCalledWith("h1");
  });

  it("opens an area to a table of path, before and after; a secret is only ever 'secret changed'", async () => {
    m.getHostBaselineDiff.mockResolvedValue(diff({
      sections: { ...diff().sections, rules: { ...diff().sections.rules, changed: [entry("e1", "system/webgui/password", { before: MARK, after: "‹secret›" })] } },
    }));
    render(<HostPage />);
    fireEvent.click((await screen.findAllByRole("button", { expanded: false })).find((b) => /baselines.area.rules/.test(b.textContent ?? ""))!);
    expect(await screen.findAllByText("baselines.sections.secretChanged")).toHaveLength(2);
    expect(document.body.textContent).not.toContain("0123456789ab");
  });

  it("marks an entry that OPNexus rolled out itself with the time, and does not give it a level", async () => {
    m.getHostBaselineDiff.mockResolvedValue(diff({
      sections: { ...diff().sections, rules: { ...diff().sections.rules, counts: { changed: 0, added: 0, removed: 0, reordered: 0, rekeyed: 0, expected: 1 },
        changed: [entry("e1", "OPNsense/Firewall/Filter/rules/rule[u]/description", { severity: "expected", reason: "expected", expected: true, rolled_out_at: "2026-12-19T10:00:00+00:00", before: "a", after: "b" })] } },
    }));
    render(<HostPage />);
    fireEvent.click((await screen.findAllByRole("button", { expanded: false })).find((b) => /baselines.area.rules/.test(b.textContent ?? ""))!);
    expect(await screen.findByText(/baselines.sections.expectedAt/)).toBeInTheDocument();
  });

  it("RV6: an added rule is one readable line without the name again, the cells sit at the top, and a cut object says how many fields are not shown", async () => {
    const value = { descr: "RV6 rule", action: "pass", interface: "lan", source_net: "192.0.2.0/24", destination_net: "198.51.100.9", protocol: "udp", destination_port: "5353", "…": "+14 more" };
    m.getHostBaselineDiff.mockResolvedValue(diff({
      sections: { ...diff().sections, rules: { ...diff().sections.rules, counts: { changed: 0, added: 1, removed: 0, reordered: 0, rekeyed: 0, expected: 0 },
        changed: [], added: [entry("a1", "OPNsense/Firewall/Filter/rules/rule[u1]", { label: "RV6 rule", value })] } },
    }));
    render(<HostPage />);
    fireEvent.click((await screen.findAllByRole("button", { expanded: false })).find((b) => /baselines.area.rules/.test(b.textContent ?? ""))!);
    const line = await screen.findByText(/pass \u00b7 udp \u00b7 lan \u00b7 192\.0\.2\.0\/24 \u2192 198\.51\.100\.9:5353/);
    expect(line.textContent).not.toContain("RV6 rule");                      // the SETTING cell names it already
    expect(line.closest("td")).toHaveClass("align-top");
    expect(document.querySelector("td")?.className).toContain("align-top");
    expect(screen.getByText(/baselines.sections.moreFields \{"count":14\}/)).toBeInTheDocument();
    expect(document.body.textContent).not.toContain("+14 more");
  });

  it("without hosts.accounts the users area names no value and says which right is missing", async () => {
    held(["backups.read", "backups.baseline"]);
    m.getHostBaselineDiff.mockResolvedValue(diff({ sections: { ...diff().sections, users: { ...diff().sections.users, changed: [entry("e2", "system/user/password")] } } }));
    render(<HostPage />);
    fireEvent.click((await screen.findAllByRole("button", { expanded: false })).find((b) => /baselines.area.users/.test(b.textContent ?? ""))!);
    expect(await screen.findByRole("note")).toHaveAttribute("data-permission", "hosts.accounts");   // the key is for the log, not the screen (U3b)
    expect(screen.queryByText("baselines.sections.before")).toBeNull();                // the users table has no value columns
  });

  it("without backups.baseline the actions are locked with the reason; restoring is locked without hosts.prepare", async () => {
    held(["backups.read"]);
    render(<HostPage />);
    const set = await screen.findByRole("button", { name: "baselines.action.set" });
    expect(set).toBeDisabled();
    expect(screen.getAllByRole("group", { name: /backups\.baseline/ }).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByRole("button", { name: "baselines.action.restore" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "baselines.action.end" })).toBeDisabled();
  });

  it("does not ask for the differences, or anything else, without backups.read", async () => {
    held(["hosts.read"]);
    render(<HostPage />);
    expect(await screen.findByRole("note")).toHaveAttribute("data-permission", "backups.read");   // the key is for the log, not the screen (U3b)
    await act(async () => {});
    expect(m.getHostBaseline).not.toHaveBeenCalled();
    expect(m.getHostBaselineDiff).not.toHaveBeenCalled();
  });

  it("while the firewall deviates, taking the state over needs a note", async () => {
    m.setHostBaseline.mockResolvedValue({ baseline, state: state({ state: "clean", sections: [] }) });
    render(<HostPage />);
    fireEvent.click(await screen.findByRole("button", { name: "baselines.action.set" }));
    const dialog = await screen.findByRole("dialog");
    const confirm = within(dialog).getByRole("button", { name: "baselines.set.confirm" });
    await waitFor(() => expect(m.listHostBackups).toHaveBeenCalled());
    expect(confirm).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText("baselines.set.note"), { target: { value: "planned change" } });
    await waitFor(() => expect(confirm).toBeEnabled());
    fireEvent.click(confirm);
    await waitFor(() => expect(m.setHostBaseline).toHaveBeenCalledWith("h1", { note: "planned change" }));
  });

  it("another backup can be chosen, and a clean firewall needs no note", async () => {
    m.getHostBaseline.mockResolvedValue(detail({ state: state({ state: "clean", sections: [], severity: null }) as BaselineDetail["state"] }));
    m.getHostBaselineDiff.mockResolvedValue(diff({ clean: true, sections: {} }));
    m.setHostBaseline.mockResolvedValue({ baseline, state: state({ state: "clean", sections: [] }) });
    render(<HostPage />);
    fireEvent.click(await screen.findByRole("button", { name: "baselines.action.other" }));
    const dialog = await screen.findByRole("dialog");
    await waitFor(() => expect(within(dialog).getAllByRole("option")).toHaveLength(2));
    fireEvent.change(within(dialog).getByLabelText("baselines.set.backup"), { target: { value: "20261218T010000000000.xml" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "baselines.set.confirm" }));
    await waitFor(() => expect(m.setHostBaseline).toHaveBeenCalledWith("h1", { snapshot_id: "20261218T010000000000.xml" }));
  });

  it("restoring opens the existing assistant with the baseline's backup", async () => {
    render(<HostPage />);
    fireEvent.click(await screen.findByRole("button", { name: "baselines.action.restore" }));
    expect(await screen.findByTestId("restore-wizard")).toHaveTextContent("20261201T000000000000.xml");
  });

  it("ends the baseline only after a confirmation", async () => {
    m.endHostBaseline.mockResolvedValue({ baseline: { ...baseline, active: false }, state: state({ state: "no_baseline", sections: [] }) });
    render(<HostPage />);
    fireEvent.click(await screen.findByRole("button", { name: "baselines.action.end" }));
    expect(m.endHostBaseline).not.toHaveBeenCalled();
    fireEvent.click(await screen.findByRole("button", { name: "baselines.end.confirm" }));
    await waitFor(() => expect(m.endHostBaseline).toHaveBeenCalledWith("h1"));
  });

  it("RV18b U1: says which backup the comparison used and how old it is", async () => {
    render(<HostPage />);
    const line = await screen.findByText(/baselines\.sections\.comparedWith/);
    expect(line.textContent).toContain('"age":');      // the age text, next to the time of the backup
  });

  it("RV18b U1: 'Back up and compare' takes a fresh backup first, then compares and reads again", async () => {
    m.triggerHostBackup.mockResolvedValue({ id: "20261222T080000000000.xml", created_at: "2026-12-22T08:00:00+00:00", size: 5 });
    m.compareHostBaseline.mockResolvedValue(state());
    render(<HostPage />);
    const reads = m.getHostBaselineDiff.mock.calls.length || 1;
    fireEvent.click(await screen.findByRole("button", { name: "baselines.action.backupCompare" }));
    await waitFor(() => expect(m.compareHostBaseline).toHaveBeenCalledWith("h1"));
    expect(m.triggerHostBackup).toHaveBeenCalledWith("h1");
    expect(m.triggerHostBackup.mock.invocationCallOrder[0]).toBeLessThan(m.compareHostBaseline.mock.invocationCallOrder[0]);
    await waitFor(() => expect(m.getHostBaselineDiff.mock.calls.length).toBeGreaterThan(reads));
  });

  it("RV18b U1: when the backup fails nothing is compared and the reason is shown", async () => {
    m.triggerHostBackup.mockRejectedValue(Object.assign(new Error("x"), { code: "UPSTREAM" }));
    render(<HostPage />);
    fireEvent.click(await screen.findByRole("button", { name: "baselines.action.backupCompare" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("err:UPSTREAM");
    expect(m.compareHostBaseline).not.toHaveBeenCalled();
  });

  it("RV18b U1: without the backup right the old 'Compare now' stays usable and the new button is locked with the reason", async () => {
    held(["backups.read", "backups.baseline"]);
    render(<HostPage />);
    expect(await screen.findByRole("button", { name: "baselines.action.compare" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "baselines.action.backupCompare" })).toBeDisabled();
    expect(screen.getAllByRole("group", { name: /hosts\.prepare/ }).length).toBeGreaterThanOrEqual(1);
  });

  it("a firewall without a baseline says so and offers to set one, and asks for no differences", async () => {
    m.getHostBaseline.mockResolvedValue(detail({ baseline: null, history: [], state: state({ state: "pending", sections: [] }) as BaselineDetail["state"] }));
    render(<HostPage />);
    expect(await screen.findByText("baselines.card.none")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "baselines.action.setFirst" })).toBeEnabled();
    expect(m.getHostBaselineDiff).not.toHaveBeenCalled();
  });
});

describe("the history", () => {
  it("lists every baseline with the firewall, who approved it and who ended it", async () => {
    m.getBaselineHistory.mockResolvedValue({ items: [
      { ...baseline, host_id: "h1", host_name: "fw-a" },
      { ...baseline, id: "b0", active: false, deactivated_by: "carol", deactivated_at: "2026-12-10T00:00:00+00:00", host_id: "h1", host_name: "fw-a", note: null },
    ] });
    render(<HistoryPage />);
    const table = await screen.findByRole("table", { name: "baselines.history.title" });
    expect(within(table).getAllByRole("row")).toHaveLength(3);
    expect(within(table).getByText("baselines.history.active")).toBeInTheDocument();
    expect(within(table).getByText(/baselines.history.endedBy/)).toHaveTextContent("carol");
  });
});

describe("the line on the firewall page", () => {
  it("says how many areas deviate and links to the baseline page", async () => {
    render(<HostBaselineLink hostId="h1" />);
    const link = await screen.findByRole("link");
    expect(link).toHaveAttribute("href", "/baselines/h1");
    expect(link).toHaveTextContent('hostDetail.baselineLink.deviating {"count":2}');
  });
  it("asks and shows nothing without backups.read", async () => {
    held(["hosts.read"]);
    render(<HostBaselineLink hostId="h1" />);
    await act(async () => {});
    expect(screen.queryByRole("link")).toBeNull();
    expect(m.getHostBaseline).not.toHaveBeenCalled();
  });
});
