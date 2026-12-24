import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";

// Fixing a deviation from the baseline (1.47, A-12): what is offered comes from the server's plan; choosing an entry chooses its whole object; the preview shows what is on the
// firewall and what will be written; a risk needs its tick; the fix needs both rights; the confirmation comes before the next firewall is offered; DNS rows go to the
// existing review of a batch change instead of being written here.
const m = vi.hoisted(() => ({
  me: vi.fn(), getBaselines: vi.fn(), getHostBaseline: vi.fn(), getHostBaselineDiff: vi.fn(), getBaselineFixPlan: vi.fn(), previewBaselineFix: vi.fn(), runBaselineFix: vi.fn(),
  confirmBaselineFix: vi.fn(), baselineFixNetworkBatch: vi.fn(), listHostBackups: vi.fn(), triggerHostBackup: vi.fn(), compareHostBaseline: vi.fn(),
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
vi.mock("@/components/RestoreWizard", () => ({ RestoreWizard: () => <div /> }));
vi.mock("@/components/network/NetworkBatchModal", () => ({
  NetworkBatchModal: ({ request, onDone }: { request: { items: unknown[] }; onDone: () => void }) => (
    <div data-testid="batch-modal">{JSON.stringify(request)}<button type="button" onClick={onDone}>batch-done</button></div>
  ),
}));

import HostPage from "../[hostId]/page";
import type { BaselineDiff, DiffEntry, FixPlan, FixPreview } from "@/lib/baselines";
import { forgetPermissions } from "@/lib/usePermissions";

const baseline = { id: "b1", snapshot_id: "20261201T000000000000.xml", sha256: "abc", approved_by: "alice", approved_at: "2026-12-01T00:00:00+00:00", note: "first", active: true, deactivated_at: null, deactivated_by: null };
const state = { state: "drift", code: null, severity: "high", alarm: true, generation: 1, compared_at: "2026-12-19T01:00:00+00:00", compared_snapshot_id: "s", sections: [], unknown_count: 0, sync_source: null, partner_name: null, duration_ms: 1 };
const detail = { host_id: "h1", name: "fw-a", cluster_name: null, enabled: true, alarm_level: "high", baseline, state, history: [baseline], marks: null };
const entry = (id: string, path: string, over: Partial<DiffEntry> = {}): DiffEntry => ({ id, path, severity: "high", reason: "area_rules", before: "a", after: "b", ...over });
const counts = (changed: number) => ({ changed, added: 0, removed: 0, reordered: 0, rekeyed: 0, expected: 0 });
const diff: BaselineDiff = {
  host_id: "h1", baseline, snapshot_id: "20261219T010000000000.xml", clean: false, unknown: [], noise_fields: [], order: [],
  sections: {
    aliases: { severity: "medium", reason: "x", counts: counts(2), truncated: false, suppressed: 0, values_hidden: false, added: [], removed: [], reordered: [], rekeyed: [],
      changed: [entry("a1", "OPNsense/Firewall/Alias/aliases/alias[u1]/content"), entry("a2", "OPNsense/Firewall/Alias/aliases/alias[u1]/description")] },
    unbound: { severity: "low", reason: "x", counts: counts(1), truncated: false, suppressed: 0, values_hidden: false, added: [], removed: [], reordered: [], rekeyed: [],
      changed: [entry("d1", "OPNsense/unboundplus/hosts/host[u2]/server")] },
    rules: { severity: "high", reason: "x", counts: counts(1), truncated: false, suppressed: 0, values_hidden: false, added: [], removed: [], reordered: [], rekeyed: [],
      changed: [entry("r1", "OPNsense/Firewall/Filter/rules/rule[u3]/action")] },
  },
};
const plan = (over: Partial<FixPlan> = {}): FixPlan => ({
  host_id: "h1", baseline_id: "b1", snapshot_id: "s",
  entries: [
    { id: "a1", area: "aliases", change: "changed", path: "p", kind: "alias", way: "reassert", reason: null, action_id: "act1" },
    { id: "a2", area: "aliases", change: "changed", path: "p", kind: "alias", way: "reassert", reason: null, action_id: "act1" },
    { id: "d1", area: "unbound", change: "changed", path: "p", kind: "dns_host", way: "network_batch", reason: null, action_id: "nact1" },
    { id: "r1", area: "rules", change: "changed", path: "p", kind: "rule", way: "none", reason: "central_differs", action_id: null },
  ],
  actions: [{ id: "act1", kind: "alias", object_id: "o1", title: "web_hosts", entry_ids: ["a1", "a2"] }],
  network_actions: [{ id: "nact1", kind: "dns_host", op: "set", title: "www", entry_ids: ["d1"] }],
  other: 2, capped: 0, fingerprint: "f", max_actions: 50, ...over,
});
const preview = (over: Partial<FixPreview> = {}): FixPreview => ({
  host_id: "h1", token: "t".repeat(64), needs_acknowledge: false, can_execute: true,
  actions: [{ id: "act1", kind: "alias", title: "web_hosts", entry_ids: ["a1", "a2"], fields: [{ field: "content", live: "203.0.113.99", desired: "203.0.113.7" }], risks: [], blocks: [] }], ...over,
});
const done = { fix_id: "fx1", status: "ok", results: [{ id: "act1", kind: "alias", title: "web_hosts", deployment_id: "d", status: "pending", written: true, revert_deadline: "2026-12-19T10:05:00+00:00" }],
  failed: null, needs_confirmation: true, revert_deadline: "2026-12-19T10:05:00+00:00" };

function held(permissions: string[]) { m.me.mockResolvedValue({ authenticated: true, role: "custom", permissions, read_only: false }); }
const ALL = ["backups.read", "backups.baseline", "policy.deploy", "hosts.prepare"];

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  forgetPermissions(); setViewport(1440);
  held(ALL);
  m.getHostBaseline.mockResolvedValue(detail);
  m.getHostBaselineDiff.mockResolvedValue(diff);
  m.getBaselineFixPlan.mockResolvedValue(plan());
  m.previewBaselineFix.mockResolvedValue(preview());
  m.runBaselineFix.mockResolvedValue(done);
  m.confirmBaselineFix.mockResolvedValue({ fix_id: "fx1", confirmed: 1 });
  m.triggerHostBackup.mockResolvedValue({ id: "20261222T080000000000.xml" });
  m.compareHostBaseline.mockResolvedValue({});
  m.getBaselines.mockResolvedValue({ alarm_level: "high", counts: {}, hosts: [{ host_id: "h1", name: "fw-a", state: "drift" }, { host_id: "h2", name: "fw-b", state: "drift" }, { host_id: "h3", name: "fw-c", state: "clean" }] });
  m.baselineFixNetworkBatch.mockResolvedValue({ items: [{ kind: "dns_host", action: "set", uuid: "u2", fields: { server: "192.0.2.10" } }], source: "api", label: "baseline" });
});

async function open(area: RegExp) {
  fireEvent.click((await screen.findAllByRole("button", { expanded: false })).find((b) => area.test(b.textContent ?? ""))!);
}

describe("what is offered", () => {
  it("shows a box for a fixable entry, the reason for one that is not, and counts what has no write path", async () => {
    render(<HostPage />);
    expect(await screen.findByTestId("fix-bar")).toHaveTextContent('baselines.fix.offered {"count":2}');
    expect(screen.getByTestId("fix-bar")).toHaveTextContent('baselines.fix.otherHint {"count":2}');
    await open(/baselines.area.aliases/);
    expect(screen.getAllByRole("checkbox")).toHaveLength(2);
    await open(/baselines.area.rules/);
    expect(screen.getByText("baselines.fix.notFixable")).toBeInTheDocument();
  });

  it("names the box with the words that are visible next to it, then the object (RV3, R11)", async () => {
    render(<HostPage />);
    await open(/baselines.area.aliases/);
    const [box] = await screen.findAllByRole("checkbox");
    expect(box).toHaveAccessibleName(/^baselines\.fix\.way(Write|Dns)[:]? ?.*baselines\.fix\.select/);
    expect(box.closest("label")).toHaveTextContent(/baselines\.fix\.way(Write|Dns)/);
  });

  it("choosing one entry of an object chooses the whole object", async () => {
    render(<HostPage />);
    await open(/baselines.area.aliases/);
    const [first, second] = await screen.findAllByRole("checkbox");
    fireEvent.click(first);
    expect(first).toBeChecked(); expect(second).toBeChecked();
    expect(screen.getByTestId("fix-bar")).toHaveTextContent('baselines.fix.chosen {"count":1}');
    fireEvent.click(second);
    expect(first).not.toBeChecked();
  });

  it("offers nothing when the plan has nothing, and does not break when the plan cannot be read", async () => {
    m.getBaselineFixPlan.mockRejectedValue(new Error("x"));
    render(<HostPage />);
    await open(/baselines.area.aliases/);
    expect(screen.queryByTestId("fix-bar")).toBeNull();
    expect(screen.queryByRole("checkbox")).toBeNull();
  });

  it("without policy.deploy the fix is locked with the reason, the boxes too", async () => {
    held(["backups.read", "backups.baseline", "hosts.prepare"]);
    render(<HostPage />);
    await open(/baselines.area.aliases/);
    const [box] = await screen.findAllByRole("checkbox");
    expect(box).toBeDisabled();
    expect(await screen.findByRole("group", { name: /policy.deploy/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "baselines.fix.open" })).toBeDisabled();
  });
});

describe("the fix", () => {
  async function choose() {
    render(<HostPage />);
    await open(/baselines.area.aliases/);
    fireEvent.click((await screen.findAllByRole("checkbox"))[0]);
    fireEvent.click(screen.getByRole("button", { name: "baselines.fix.open" }));
    return screen.findByTestId("fix-dialog");
  }

  it("shows what the firewall has and what will be written, and writes with the token of the preview", async () => {
    const dialog = await choose();
    await within(dialog).findByTestId("fix-action-act1");
    expect(m.previewBaselineFix).toHaveBeenCalledWith("h1", ["act1"]);
    expect(within(dialog).getByText("203.0.113.99")).toBeInTheDocument();
    expect(within(dialog).getByText("203.0.113.7")).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole("button", { name: "baselines.fix.run" }));
    await waitFor(() => expect(m.runBaselineFix).toHaveBeenCalledWith("h1", ["act1"], "t".repeat(64), false));
    expect(await within(dialog).findByTestId("fix-done")).toBeInTheDocument();
  });

  it("RV6: while the firewall is being read (about 3 s) the dialog shows a busy line, a hint and a skeleton, not one dull sentence", async () => {
    let finish: (p: unknown) => void = () => {};
    m.previewBaselineFix.mockReturnValue(new Promise((resolve) => { finish = resolve; }));
    const dialog = await choose();
    const busy = within(dialog).getByTestId("fix-checking");
    expect(busy).toHaveAttribute("aria-busy", "true");
    expect(within(busy).getByRole("status")).toHaveTextContent("baselines.fix.checking");
    expect(busy).toHaveTextContent("baselines.fix.checkingHint");
    finish(preview());
    await within(dialog).findByTestId("fix-action-act1");
    expect(within(dialog).queryByTestId("fix-checking")).toBeNull();
  });

  it("a management risk needs its tick before the fix can be started, and the tick goes with the call", async () => {
    m.previewBaselineFix.mockResolvedValue(preview({ needs_acknowledge: true, actions: [{ ...preview().actions[0], risks: [{ code: "MANAGEMENT_PATH_AT_RISK", params: { hosts: "fw-a" } }] }] }));
    const dialog = await choose();
    const run = await within(dialog).findByRole("button", { name: "baselines.fix.run" });
    expect(within(dialog).getByText("err:MANAGEMENT_PATH_AT_RISK")).toBeInTheDocument();
    expect(run).toBeDisabled();
    fireEvent.click(within(dialog).getByRole("checkbox"));
    expect(run).toBeEnabled();
    fireEvent.click(run);
    await waitFor(() => expect(m.runBaselineFix).toHaveBeenCalledWith("h1", ["act1"], "t".repeat(64), true));
  });

  it("a block stops the fix: the button stays off and the reason is shown", async () => {
    m.previewBaselineFix.mockResolvedValue(preview({ can_execute: false, actions: [{ ...preview().actions[0], blocks: [{ code: "BASELINE_FIX_NOT_ON_FIREWALL", params: {} }] }] }));
    const dialog = await choose();
    expect(await within(dialog).findByText("err:BASELINE_FIX_NOT_ON_FIREWALL")).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "baselines.fix.run" })).toBeDisabled();
  });

  it("an object written is confirmed by the person, then the next firewall with a deviation is offered, not before", async () => {
    const dialog = await choose();
    fireEvent.click(await within(dialog).findByRole("button", { name: "baselines.fix.run" }));
    await within(dialog).findByTestId("fix-done");
    expect(within(dialog).queryByTestId("fix-next")).toBeNull();
    fireEvent.click(within(dialog).getByRole("button", { name: "baselines.fix.confirm" }));
    await waitFor(() => expect(m.confirmBaselineFix).toHaveBeenCalledWith("h1", "fx1"));
    const next = await within(dialog).findByTestId("fix-next");
    expect(within(next).getByRole("link", { name: "fw-b" })).toHaveAttribute("href", "/baselines/h2");
    expect(within(next).queryByText("fw-c")).toBeNull();                        // clean
    expect(within(next).queryByText("fw-a")).toBeNull();                        // this one
  });

  it("RV21a: once the person keeps what the fix wrote, the comparison is made again from a fresh backup and the page reads it, so the old deviation does not stay", async () => {
    const dialog = await choose();
    fireEvent.click(await within(dialog).findByRole("button", { name: "baselines.fix.run" }));
    await within(dialog).findByTestId("fix-done");
    const readsBefore = m.getHostBaseline.mock.calls.length;
    fireEvent.click(within(dialog).getByRole("button", { name: "baselines.fix.confirm" }));
    await waitFor(() => expect(m.compareHostBaseline).toHaveBeenCalledWith("h1"));
    expect(m.triggerHostBackup).toHaveBeenCalledWith("h1");
    expect(m.confirmBaselineFix.mock.invocationCallOrder[0]).toBeLessThan(m.triggerHostBackup.mock.invocationCallOrder[0]);
    expect(m.triggerHostBackup.mock.invocationCallOrder[0]).toBeLessThan(m.compareHostBaseline.mock.invocationCallOrder[0]);
    await waitFor(() => expect(m.getHostBaseline.mock.calls.length).toBeGreaterThan(readsBefore));
  });

  it("RV21a: when the backup cannot be made the confirmation still stands and the page is read again", async () => {
    m.triggerHostBackup.mockRejectedValue(Object.assign(new Error("x"), { code: "UPSTREAM" }));
    const dialog = await choose();
    fireEvent.click(await within(dialog).findByRole("button", { name: "baselines.fix.run" }));
    await within(dialog).findByTestId("fix-done");
    fireEvent.click(within(dialog).getByRole("button", { name: "baselines.fix.confirm" }));
    await waitFor(() => expect(m.triggerHostBackup).toHaveBeenCalled());
    expect(m.compareHostBaseline).not.toHaveBeenCalled();
    expect(await within(dialog).findByTestId("fix-next")).toBeInTheDocument();
  });

  it("a series that stopped part way says where", async () => {
    m.runBaselineFix.mockResolvedValue({ ...done, status: "partial", failed: { id: "x", title: "second", code: "BASELINE_FIX_NOT_TARGET", params: {} } });
    const dialog = await choose();
    fireEvent.click(await within(dialog).findByRole("button", { name: "baselines.fix.run" }));
    await within(dialog).findByTestId("fix-done");
    expect(within(dialog).getByText(/baselines.fix.failedAt/)).toBeInTheDocument();
  });

  it("a refused fix shows the server's reason and writes nothing more", async () => {
    m.runBaselineFix.mockRejectedValue({ code: "BASELINE_FIX_PREVIEW_STALE" });
    const dialog = await choose();
    fireEvent.click(await within(dialog).findByRole("button", { name: "baselines.fix.run" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("err:BASELINE_FIX_PREVIEW_STALE");
    expect(within(dialog).queryByTestId("fix-done")).toBeNull();
  });
});

describe("DNS rows", () => {
  it("are handed to the review of the batch change, not written here", async () => {
    render(<HostPage />);
    await open(/baselines.area.unbound/);
    fireEvent.click((await screen.findAllByRole("checkbox")).at(-1)!);
    fireEvent.click(screen.getByRole("button", { name: "baselines.fix.openDns" }));
    const modal = await screen.findByTestId("batch-modal");
    expect(m.baselineFixNetworkBatch).toHaveBeenCalledWith("h1", ["nact1"]);
    expect(modal).toHaveTextContent('"action":"set"');
    expect(m.runBaselineFix).not.toHaveBeenCalled();
  });

  // RV30 (audit 3): the page reloaded the OLD comparison after the DNS fix, so the same fix was offered again and a second click wrote a second identical override.
  it("makes a fresh backup and comparison once the DNS batch is applied (the old comparison is not shown again)", async () => {
    render(<HostPage />);
    await open(/baselines.area.unbound/);
    fireEvent.click((await screen.findAllByRole("checkbox")).at(-1)!);
    fireEvent.click(screen.getByRole("button", { name: "baselines.fix.openDns" }));
    await screen.findByTestId("batch-modal");
    m.triggerHostBackup.mockClear();
    m.compareHostBaseline.mockClear();
    fireEvent.click(screen.getByRole("button", { name: "batch-done" }));
    await waitFor(() => expect(m.compareHostBaseline).toHaveBeenCalledWith("h1"));
    expect(m.triggerHostBackup).toHaveBeenCalledWith("h1");
    expect(m.triggerHostBackup.mock.invocationCallOrder[0]).toBeLessThan(m.compareHostBaseline.mock.invocationCallOrder[0]);
  });
});

describe("what the page says about the rest (U3a)", () => {
  it("says 'has no write path' without the word 'other' when nothing at all can be fixed from here", async () => {
    m.getBaselineFixPlan.mockResolvedValue(plan({ actions: [], network_actions: [], entries: [], other: 1 }));
    render(<HostPage />);
    const bar = await screen.findByTestId("fix-bar");
    expect(bar).toHaveTextContent('baselines.fix.otherOnly {"count":1}');
    expect(bar).not.toHaveTextContent("baselines.fix.noneOffered");
    expect(bar).not.toHaveTextContent("baselines.fix.otherHint");
  });

  it("names the object behind a key in the path and keeps the identifier as the detail", async () => {
    const named = { ...diff, sections: { ...diff.sections, rules: { ...diff.sections.rules, changed: [entry("r1", "OPNsense/Firewall/Filter/rules/rule[a00d53d2-8107]/description", { label: "ALLOW ANY" })] } } };
    m.getHostBaselineDiff.mockResolvedValue(named);
    render(<HostPage />);
    await open(/baselines.area.rules/);
    const cell = await screen.findByText(/rules › rule “ALLOW ANY” › description/);
    expect(cell.textContent).not.toContain("a00d53d2");
    expect(cell).toHaveAttribute("title", expect.stringContaining("a00d53d2-8107"));
  });

  it("shows what waits for a confirmation and confirms the fix from the page", async () => {
    m.getBaselineFixPlan.mockResolvedValueOnce(plan({ pending: [{ kind: "alias", title: "web_hosts", deadline: "2026-12-19T10:05:00+00:00", object_id: "o1", fix_id: "fx1" }] }));
    m.getBaselineFixPlan.mockResolvedValue(plan({ pending: [] }));
    render(<HostPage />);
    const banner = await screen.findByTestId("pending-confirmation");
    expect(banner).toHaveTextContent("baselines.pending.title");
    expect(banner).toHaveTextContent("web_hosts");
    fireEvent.click(within(banner).getByRole("button", { name: "baselines.fix.confirm" }));
    await waitFor(() => expect(m.confirmBaselineFix).toHaveBeenCalledWith("h1", "fx1"));
    await waitFor(() => expect(screen.queryByTestId("pending-confirmation")).toBeNull());
  });

  it("an ordinary roll-out that waits links to the object's page instead of offering a confirm here", async () => {
    m.getBaselineFixPlan.mockResolvedValue(plan({ pending: [{ kind: "rule", title: "Allow web", deadline: "2026-12-19T10:05:00+00:00", object_id: "o2", fix_id: null }] }));
    render(<HostPage />);
    const banner = await screen.findByTestId("pending-confirmation");
    expect(within(banner).getByRole("link", { name: "baselines.pending.open" })).toHaveAttribute("href", "/rules");
    expect(within(banner).queryByRole("button")).toBeNull();
  });

  it("after Fix now the result says 'written, confirm now' (not a green 'fixed') until it is confirmed", async () => {
    render(<HostPage />);
    await open(/baselines.area.aliases/);
    fireEvent.click((await screen.findAllByRole("checkbox"))[0]);
    fireEvent.click(screen.getByRole("button", { name: "baselines.fix.open" }));
    const dialog = await screen.findByTestId("fix-dialog");
    fireEvent.click(await within(dialog).findByRole("button", { name: "baselines.fix.run" }));
    const result = await within(dialog).findByTestId("fix-done");
    expect(result).toHaveTextContent("baselines.fix.status.written");
    fireEvent.click(within(dialog).getByRole("button", { name: "baselines.fix.confirm" }));
    await waitFor(() => expect(within(dialog).getByTestId("fix-done")).toHaveTextContent("baselines.fix.status.ok"));
  });
});
