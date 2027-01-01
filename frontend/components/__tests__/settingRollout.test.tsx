import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import type { FleetHost, FleetRow } from "@/lib/fleetSettings";
import type { Rollout, RolloutItem, RolloutPreview } from "@/lib/settingRollout";

const api = {
  previewRollout: vi.fn(), createRollout: vi.fn(), getRolloutPreview: vi.fn(), deleteRollout: vi.fn(), startRollout: vi.fn(),
  listRollouts: vi.fn(), resumeRollout: vi.fn(), confirmRollout: vi.fn(), revertRollout: vi.fn(), cancelRollout: vi.fn(), undoRollout: vi.fn(),
};
vi.mock("@/lib/api", async (importOriginal) => ({ ...(await importOriginal<typeof import("@/lib/api")>()), api: new Proxy({}, { get: (_t, name: string) => (...a: unknown[]) => (api as Record<string, (...x: unknown[]) => unknown>)[name](...a) }) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
const approval = { on: false, asked: 0 };
vi.mock("@/components/ApprovalRequestDialog", () => ({
  useApproval: () => ({
    requires: () => approval.on,
    guard: async (run: () => Promise<unknown>) => {
      if (approval.on) { approval.asked += 1; return { pending: true, request: {} }; }
      return { pending: false, value: await run() };
    },
  }),
}));
const held = { missing: null as string | null };
vi.mock("@/components/ui/PermissionLock", async () => ({
  useMissingPermission: () => held.missing,
  PermissionLock: ({ missing, children }: { missing?: string | null; children: React.ReactNode }) => <span data-testid={missing ? "locked" : undefined}>{children}</span>,
}));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => async () => true }));
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({
    language: "en", locale: "en-GB", setLanguage: () => {},
    t: (key: string, params?: Record<string, string | number>) => (params ? `${key} ${Object.values(params).join("|")}` : key),
    ts: (s: string) => s,
    errorMessage: (e: unknown, fallback = "common.requestFailed") => (e as { code?: string } | null)?.code ?? fallback,
  }),
}));

import { FleetSettingsMatrix } from "@/components/FleetSettingsMatrix";
import { SettingRolloutDialog, rolloutRiskText } from "@/components/settings/SettingRolloutDialog";
import { RolloutCard, SettingRolloutsPanel, resultText } from "@/components/settings/SettingRolloutsPanel";
import {
  canUndoRollout, hostsWithEntry, isLiveRollout, itemBefore, itemsByWave, startBlock, undoWould, minutesLeft, readOnlyReason, rolloutKeyOfRow, rolloutProgress, settingKindOfRow, syslogKeyOfName, valueOf,
} from "@/lib/settingRollout";

const TOKEN = "t".repeat(64);
const FRESH = new Date(Date.now() - 3600_000).toISOString();     // an hour old: recent enough to copy from (RV7 B5)
const hosts: FleetHost[] = [
  { id: "a", name: "fw-a", cluster: null, groups: [], backup: { state: "ok", at: FRESH } },
  { id: "b", name: "fw-b", cluster: null, groups: [], backup: { state: "ok", at: FRESH } },
];
const matrixRow = (over: Partial<FleetRow>): FleetRow => ({
  key: "tunable:net.inet.ip.redirect", area: "tunables", kind: "tunable", type: "tunable", name: "net.inet.ip.redirect", note: null, compare: true,
  cells: { a: "0", b: null }, differs: true, baseline: "0", tie: false, deviating: ["b"], reference: false, ...over,
});

const preview = (over: Partial<RolloutPreview> = {}): RolloutPreview => ({
  token: TOKEN, kind: "tunable", key: "net.inet.ip.redirect", mode: "apply", desired: { tunable: "net.inet.ip.redirect", value: "0" },
  rows: [{ host_id: "b", host_name: "fw-b", cluster_name: null, wave: 0, position: 0, action: "add", change: true, uuid: null, status: "ok", type: "w", default: "1", sync_role: "none",
    sync_source: null, before: null, send: { tunable: "net.inet.ip.redirect", value: "0" }, reboot_needed: false, changed_since_preview: false, blocks: [] }],
  waves: [["b"]], options: { canary_host_id: "b", wave_size: null, confirm_minutes: 10 }, blocks: [], risks: [], warnings: [], can_execute: true, requires_acknowledgement: false,
  acknowledge: [], boot_tunable: false, source: null, ...over,
});
const item = (over: Partial<RolloutItem> = {}): RolloutItem => ({
  id: "i1", host_id: "b", host_name: "fw-b", wave: 0, position: 0, action: "add", status: "queued", phase: null, started_at: null, finished_at: null, code: null, params: {}, attempts: 0,
  revert_deadline: null, before: {}, send: { tunable: "net.inet.ip.redirect", value: "0" }, type: "w", health: null, reboot_needed: false, ...over,
});
const job = (over: Partial<Rollout> = {}): Rollout => ({
  id: "j1", kind: "tunable", key: "net.inet.ip.redirect", mode: "apply", desired: {}, source: {}, undo_of: null, skipped_unchanged: [], skipped_changed: [], status: "running", pause_reason: null,
  pause_detail: null, current_wave: 0, wave_count: 1, options: {}, created_by: "ann", created_at: "2026-12-19T10:00:00Z", started_by: "ann", started_at: "2026-12-19T10:00:00Z",
  finished_at: null, confirm_deadline: null, counts: {}, items: [item()], boot_tunable: false, ...over,
});

beforeEach(() => {
  setViewport(1440);
  Object.values(api).forEach((fn) => fn.mockReset());
  approval.on = false;
  approval.asked = 0;
  held.missing = null;
});

describe("helpers of the settings roll-out", () => {
  it("reads the key of a matrix row: tunable name, or transport|host|port of a log target (IPv6 in brackets, empty port = 514)", () => {
    expect(rolloutKeyOfRow({ kind: "tunable", name: "net.inet.ip.redirect" })).toBe("net.inet.ip.redirect");
    expect(syslogKeyOfName("udp4 192.0.2.10:514")).toBe("udp4|192.0.2.10|514");
    expect(syslogKeyOfName("tls6 [2001:db8::10]:6514")).toBe("tls6|2001:db8::10|6514");
    expect(syslogKeyOfName("udp4 192.0.2.10:")).toBe("udp4|192.0.2.10|514");
    expect(syslogKeyOfName("nonsense")).toBeNull();
    expect(rolloutKeyOfRow({ kind: "cron", name: "daily" })).toBeNull();
    expect(settingKindOfRow({ kind: "syslog" })).toBe("syslog_destination");
    expect(settingKindOfRow({ kind: "user" })).toBeNull();
  });

  it("says why a row is display only", () => {
    expect(readOnlyReason({ kind: "setting", note: "guarded_change", key: "system.hostname", area: "system" })).toBe("guarded_change");
    expect(readOnlyReason({ kind: "setting", note: "management_path", key: "x", area: "access" })).toBe("management_path");
    expect(readOnlyReason({ kind: "cron", note: null, key: "c", area: "cron" })).toBe("cron");
    expect(readOnlyReason({ kind: "user", note: null, key: "u", area: "accounts" })).toBe("accounts");
    expect(readOnlyReason({ kind: "group", note: null, key: "g", area: "accounts" })).toBe("accounts");
    expect(readOnlyReason({ kind: "category", note: null, key: "c", area: "categories" })).toBe("categories");
    expect(readOnlyReason({ kind: "setting", note: null, key: "x", area: "logging" })).toBe("logging_general");
    expect(readOnlyReason({ kind: "tunable", note: null, key: "t", area: "tunables" })).toBeNull();
    expect(readOnlyReason({ kind: "syslog", note: null, key: "s", area: "logging" })).toBeNull();
  });

  it("counts progress, groups by wave, counts down in whole minutes and knows what can be taken back", () => {
    const j = job({ status: "done", items: [item({ id: "1", status: "confirmed" }), item({ id: "2", status: "failed", wave: 1 }), item({ id: "3", status: "unchanged", wave: 1, action: "none" })] });
    expect(rolloutProgress(j)).toEqual({ finished: 2, skipped: 0, total: 3 });
    expect(itemsByWave(j).map((w) => [w.wave, w.items.length])).toEqual([[0, 1], [1, 2]]);
    expect(canUndoRollout(j)).toBe(true);
    expect(canUndoRollout(job())).toBe(false);
    expect(isLiveRollout(job({ status: "awaiting_confirm" }))).toBe(true);
    expect(isLiveRollout(job({ status: "paused" }))).toBe(false);
    expect(isLiveRollout(job({ status: "cancelling" }))).toBe(true);                       // being stopped: still asked about
    const now = Date.parse("2026-12-19T10:00:00Z");
    expect(minutesLeft("2026-12-19T10:04:30Z", now)).toBe(5);
    expect(minutesLeft("2026-12-19T09:00:00Z", now)).toBe(0);
    expect(minutesLeft(null, now)).toBeNull();
    expect(hostsWithEntry({ cells: { a: "0", b: null, c: "" } })).toEqual(["a", "c"]);
    expect(valueOf("tunable", { tunable: "x", value: "0" })).toBe("0");
    expect(valueOf("syslog_destination", { transport: "udp4", hostname: "192.0.2.10", port: "514", description: "central" })).toBe("udp4 192.0.2.10:514 · central");
    expect(valueOf("tunable", null)).toBe("");
  });

  it("writes a result code as words; a code nobody knows is shown as it is", () => {
    const key = (k: string) => k;
    expect(resultText(key as never, { code: "something_new", params: {}, host_name: "fw-b" })).toBe("something_new");
    expect(resultText(key as never, { code: null, params: {}, host_name: "fw-b" })).toBeNull();
    expect(rolloutRiskText(((k: string, p?: Record<string, string>) => (p ? `${k} ${p.host}` : k)) as never, "blocks", { code: "setting_forbidden", params: {}, host: "fw-b" })).toBe("network.blocks.setting_forbidden fw-b");
  });
});

describe("the matrix offers the roll-out (A-13) and says why a row is display only", () => {
  const renderMatrix = (rows: FleetRow[], onRollout = vi.fn()) => {
    render(<FleetSettingsMatrix hosts={hosts} rows={rows} areas={["system", "logging", "tunables", "cron"]} referenceId={null} lockedAccounts={false} masked={false} onRollout={onRollout} />);
    return onRollout;
  };

  it("opens the dialog for a tunable row, both ways", () => {
    const onRollout = renderMatrix([matrixRow({})]);
    fireEvent.click(screen.getByRole("button", { name: "fleetSettings.rollout.apply net.inet.ip.redirect" }));
    expect(onRollout).toHaveBeenCalledWith(expect.objectContaining({ name: "net.inet.ip.redirect" }), "apply");
    fireEvent.click(screen.getByRole("button", { name: "fleetSettings.rollout.remove net.inet.ip.redirect" }));
    expect(onRollout).toHaveBeenLastCalledWith(expect.anything(), "remove");
  });

  it("offers no removal where no firewall has the entry", () => {
    renderMatrix([matrixRow({ cells: { a: null, b: null } })]);
    expect(screen.queryByRole("button", { name: /fleetSettings.rollout.remove/ })).toBeNull();
  });

  it("shows a reason, tied to the row header, for the rows that cannot be rolled out", () => {
    renderMatrix([matrixRow({ key: "cron:daily", area: "cron", kind: "cron", type: "state", name: "daily", cells: { a: "on", b: "on" } })]);
    const reason = screen.getByTestId("row-readonly-cron");
    expect(reason.textContent).toBe("fleetSettings.readonly.cron");
    expect(screen.getByRole("rowheader", { name: /daily/ }).getAttribute("aria-describedby")).toBe(reason.id);
    expect(screen.queryByRole("button", { name: /fleetSettings.rollout/ })).toBeNull();
  });

  it("locks the actions without hosts.prepare", () => {
    held.missing = "hosts.prepare";
    renderMatrix([matrixRow({})]);
    expect(screen.getByTestId("locked")).toBeTruthy();
    expect((screen.getByRole("button", { name: "fleetSettings.rollout.apply net.inet.ip.redirect" }) as HTMLButtonElement).disabled).toBe(true);
  });
});

describe("the roll-out dialog", () => {
  const open = (props: Partial<React.ComponentProps<typeof SettingRolloutDialog>> = {}) => {
    const onDone = vi.fn();
    const onClose = vi.fn();
    render(<SettingRolloutDialog kind="tunable" settingKey="net.inet.ip.redirect" label="net.inet.ip.redirect" mode="apply" hosts={hosts} holders={["a"]} referenceId="a" onClose={onClose} onDone={onDone} {...props} />);
    return { onDone, onClose };
  };
  async function toReview() {
    fireEvent.click(screen.getByRole("button", { name: "settingRollout.next" }));
    fireEvent.click(screen.getByTestId("setting-host-b"));                 // nothing is ticked at the start (U22); fw-a is the source of the value, so fw-b is the target
    fireEvent.click(screen.getByRole("button", { name: "settingRollout.toPreview" }));
    await screen.findByTestId("setting-rollout-preview");
  }

  it("previews, starts the saved draft with the token and the acknowledged risks of the preview, and says it started", async () => {
    const p = preview({ risks: [{ code: "tunable_boot_after_reboot", params: {} }], acknowledge: ["tunable_boot_after_reboot"], requires_acknowledgement: true });
    api.previewRollout.mockResolvedValue(p);
    api.createRollout.mockResolvedValue(job({ id: "j9", status: "draft" }));
    api.getRolloutPreview.mockResolvedValue(p);
    api.startRollout.mockResolvedValue(job({ id: "j9" }));
    const { onDone } = open();
    await toReview();
    expect(api.previewRollout).toHaveBeenCalledWith(expect.objectContaining({ kind: "tunable", key: "net.inet.ip.redirect", mode: "apply", reference_host_id: "a", host_ids: ["b"] }));
    const start = screen.getByRole("button", { name: "settingRollout.start" }) as HTMLButtonElement;
    expect(start.disabled).toBe(true);                                       // the risk is not confirmed yet
    fireEvent.click(screen.getByTestId("setting-ack-tunable_boot_after_reboot"));
    expect(start.disabled).toBe(false);
    fireEvent.click(start);
    await waitFor(() => expect(onDone).toHaveBeenCalled());
    expect(api.startRollout).toHaveBeenCalledWith("j9", { preview_token: TOKEN, acknowledged_risks: ["tunable_boot_after_reboot"] });
  });

  it("does not start when the saved draft's own preview differs: it shows the new one and deletes the draft", async () => {
    api.previewRollout.mockResolvedValue(preview());
    api.createRollout.mockResolvedValue(job({ id: "j9", status: "draft" }));
    api.getRolloutPreview.mockResolvedValue(preview({ token: "u".repeat(64) }));
    api.deleteRollout.mockResolvedValue(undefined);
    const { onDone } = open();
    await toReview();
    fireEvent.click(screen.getByRole("button", { name: "settingRollout.start" }));
    await waitFor(() => expect(api.deleteRollout).toHaveBeenCalledWith("j9"));
    expect(api.startRollout).not.toHaveBeenCalled();
    expect(onDone).not.toHaveBeenCalled();
    expect(screen.getByRole("status").textContent).toBe("settingRollout.changed");
  });

  it("shows a block and offers no start", async () => {
    api.previewRollout.mockResolvedValue(preview({ can_execute: false, blocks: [{ code: "setting_forbidden", params: {}, host: "fw-b" }] }));
    open();
    await toReview();
    expect(screen.getByRole("alert").textContent).toContain("network.blocks.setting_forbidden");
    expect((screen.getByRole("button", { name: "settingRollout.start" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("names a value that counts only after a restart", async () => {
    api.previewRollout.mockResolvedValue(preview({ boot_tunable: true }));
    open();
    await toReview();
    expect(screen.getByTestId("setting-boot-note")).toBeTruthy();
  });

  it("sends a request instead of starting when this area needs approval; the draft stays", async () => {
    approval.on = true;
    api.previewRollout.mockResolvedValue(preview());
    api.createRollout.mockResolvedValue(job({ id: "j9", status: "draft" }));
    api.getRolloutPreview.mockResolvedValue(preview());
    const { onDone } = open();
    await toReview();
    fireEvent.click(screen.getByRole("button", { name: "approvals.requestButton" }));
    await waitFor(() => expect(onDone).toHaveBeenCalledWith(null));
    expect(approval.asked).toBe(1);
    expect(api.startRollout).not.toHaveBeenCalled();
    expect(api.deleteRollout).not.toHaveBeenCalled();
  });

  it("removes everywhere: starts at the firewalls, no value to enter, no source", async () => {
    api.previewRollout.mockResolvedValue(preview({ mode: "remove" }));
    open({ mode: "remove" });
    expect(screen.queryByTestId("setting-source-reference")).toBeNull();
    expect(screen.getByRole("button", { name: "settingRollout.toPreview" })).toBeDisabled();       // nothing ticked yet
    fireEvent.click(screen.getByRole("button", { name: /settingRollout\.selectHolders/ }));
    fireEvent.click(screen.getByRole("button", { name: "settingRollout.toPreview" }));
    await screen.findByTestId("setting-rollout-preview");
    expect(api.previewRollout).toHaveBeenCalledWith(expect.objectContaining({ mode: "remove", reference_host_id: null, desired: undefined, host_ids: ["a"] }));
  });

  it("starts with no firewall ticked; the buttons choose all, those that have it, or none (U22)", () => {
    open();
    fireEvent.click(screen.getByRole("button", { name: "settingRollout.next" }));
    const boxes = () => hosts.map((h) => (screen.getByTestId(`setting-host-${h.id}`) as HTMLInputElement).checked);
    expect(boxes()).toEqual(hosts.map(() => false));
    fireEvent.click(screen.getByRole("button", { name: /settingRollout\.selectAll/ }));
    expect(boxes()).toEqual(hosts.map(() => true));
    fireEvent.click(screen.getByRole("button", { name: "settingRollout.selectNone" }));
    expect(boxes()).toEqual(hosts.map(() => false));
    fireEvent.click(screen.getByRole("button", { name: /settingRollout\.selectHolders/ }));
    expect(boxes()).toEqual(hosts.map((h) => h.id === "a"));
  });

  it("without hosts.operate the start button is locked", async () => {
    held.missing = "hosts.operate";
    api.previewRollout.mockResolvedValue(preview());
    open();
    await toReview();
    expect(screen.getByTestId("locked")).toBeTruthy();
    expect((screen.getByRole("button", { name: "settingRollout.start" }) as HTMLButtonElement).disabled).toBe(true);
  });
});

describe("1.47 S2-B1: a test firewall that is left out, the HA-pair sentence, a refusal of the server", () => {
  const trio: FleetHost[] = [
    { id: "a", name: "fw-a", cluster: null, groups: [], backup: { state: "ok", at: "2026-12-19T08:00:00Z" } },
    { id: "b", name: "fw-b", cluster: "lab-ha", groups: [], backup: { state: "ok", at: "2026-12-19T08:00:00Z" } },
    { id: "c", name: "fw-c", cluster: "lab-ha", groups: [], backup: { state: "ok", at: "2026-12-19T08:00:00Z" } },
  ];
  const row = (id: string, name: string) => ({ ...preview().rows[0], host_id: id, host_name: name });
  async function review(canaryId: string, p: RolloutPreview) {
    api.previewRollout.mockResolvedValue(p);
    render(<SettingRolloutDialog kind="tunable" settingKey="net.inet.ip.redirect" label="x" mode="remove" hosts={trio} holders={[]} referenceId={null} onClose={vi.fn()} onDone={vi.fn()} />);
    for (const id of ["a", "b", "c"]) fireEvent.click(screen.getByTestId(`setting-host-${id}`));
    fireEvent.change(screen.getByRole("combobox", { name: /settingRollout\.canary$/ }), { target: { value: canaryId } });
    fireEvent.click(screen.getByRole("button", { name: "settingRollout.toPreview" }));
    await screen.findByTestId("setting-rollout-preview");
  }

  it("names the swap when the chosen test firewall is already as wanted, and does not call a standalone firewall part of a pair", async () => {
    await review("a", preview({ rows: [row("b", "fw-b"), row("c", "fw-c")], waves: [["b", "c"]], skipped_unchanged: ["fw-a"], options: { canary_host_id: "b", wave_size: null, confirm_minutes: 10 } }));
    expect(screen.getByTestId("setting-canary-left-out").textContent).toBe("settingRollout.canaryLeftOut fw-a|fw-b");
    // the new test firewall really is in a pair, written together: the pair sentence names IT, not the one that was left out
    expect(screen.getByTestId("setting-canary-together").textContent).toBe("settingRollout.canaryTogether fw-b");
  });

  it("says nothing about a pair when the test firewall is standalone, and nothing about a swap when it stays", async () => {
    await review("a", preview({ rows: [row("a", "fw-a"), row("b", "fw-b"), row("c", "fw-c")], waves: [["a"], ["b", "c"]], options: { canary_host_id: "a", wave_size: null, confirm_minutes: 10 } }));
    expect(screen.queryByTestId("setting-canary-left-out")).toBeNull();
    expect(screen.queryByTestId("setting-canary-together")).toBeNull();
  });

  it("says so when no firewall is left to be the test firewall", async () => {
    await review("a", preview({ rows: [row("b", "fw-b")], waves: [["b"]], options: { canary_host_id: null, wave_size: null, confirm_minutes: 10 } }));
    expect(screen.getByTestId("setting-canary-left-out").textContent).toBe("settingRollout.canaryLeftOutNone fw-a");
  });

  it("shows a refusal of the server (422 with the field) as a readable line next to the Start button, never a silent dialog", async () => {
    await review("", preview({ rows: [row("b", "fw-b")], waves: [["b"]] }));
    api.createRollout.mockRejectedValue({ code: "SETTING_ROLLOUT_INVALID", params: { field: "canary_host_id" } });
    fireEvent.click(screen.getByRole("button", { name: "settingRollout.start" }));
    const line = await screen.findByTestId("setting-rollout-error");
    expect(line.getAttribute("role")).toBe("alert");
    expect(line.textContent).toBe("settingRollout.invalid settingRollout.invalidFields.canary_host_id");
    // the line sits in the button row (not above the long step, out of sight), so it is seen where the click happened
    expect(line.parentElement!.contains(screen.getByRole("button", { name: "settingRollout.start" }))).toBe(true);
  });

  it("any other refusal is a line too (the generic text)", async () => {
    await review("", preview({ rows: [row("b", "fw-b")], waves: [["b"]] }));
    api.createRollout.mockRejectedValue(new Error("boom"));
    fireEvent.click(screen.getByRole("button", { name: "settingRollout.start" }));
    expect((await screen.findByTestId("setting-rollout-error")).textContent).toBe("settingRollout.startFailed");
  });
});

describe("1.47 S2-B2: the first column of the fleet matrix is narrow on a phone", () => {
  it("caps the sticky first column at 8.75 rem below 768 px and gives it the old width from 768 px", async () => {
    const { FIRST_COLUMN } = await import("@/components/FleetSettingsMatrix");
    expect(FIRST_COLUMN).toContain("max-w-[8.75rem]");
    expect(FIRST_COLUMN).toContain("md:max-w-[22rem]");
    expect(FIRST_COLUMN).toContain("md:min-w-[14rem]");
    expect(FIRST_COLUMN).toContain("[overflow-wrap:anywhere]");                 // a long name wraps instead of widening the column
    expect(FIRST_COLUMN).not.toMatch(/(^| )(min|max)-w-\[(1[4-9]|2\d)rem\]/);   // no wide width without the md: prefix
  });

  it("uses it on the header and on every row header of the matrix", () => {
    const { container } = render(<FleetSettingsMatrix hosts={hosts} rows={[matrixRow({}), matrixRow({ key: "tunable:x", name: "x" })]} areas={["tunables"]} referenceId={null} lockedAccounts={false} masked={false} />);
    const firsts = [...container.querySelectorAll("th.sticky")].filter((th) => th.getAttribute("colspan") === null);
    expect(firsts.length).toBe(3);                                             // the header "Setting" and two rows
    for (const th of firsts) expect(th.className).toContain("max-w-[8.75rem]");
  });
});

describe("the roll-out list", () => {
  it("lists the roll-outs; a wave that waits can be confirmed or taken back, with the time left read out politely", async () => {
    const deadline = new Date(Date.now() + 7 * 60000).toISOString();
    api.listRollouts.mockResolvedValue({ jobs: [job({ status: "awaiting_confirm", pause_detail: { wave: 0 }, confirm_deadline: deadline, boot_tunable: true,
      items: [item({ status: "pending_confirm", code: "written", health: "ok", revert_deadline: deadline })] })] });
    api.confirmRollout.mockResolvedValue(job());
    render(<SettingRolloutsPanel />);
    const card = await screen.findByTestId("setting-rollout-j1");
    expect(within(card).getByTestId("setting-rollout-wait")).toBeTruthy();
    expect(within(card).getByTestId("setting-rollout-countdown").getAttribute("aria-live")).toBe("polite");
    expect(within(card).getByTestId("setting-rollout-countdown").textContent).toBe("settingRollout.timeLeft 7");
    expect(within(card).getByTestId("setting-rollout-boot")).toBeTruthy();
    fireEvent.click(within(card).getByTestId("setting-rollout-confirm"));
    await waitFor(() => expect(api.confirmRollout).toHaveBeenCalledWith("j1"));
    expect(within(card).getByTestId("setting-rollout-revert")).toBeTruthy();
  });

  it("takes a wave back after the question was answered with yes", async () => {
    api.revertRollout.mockResolvedValue(job({ status: "cancelled" }));
    render(<RolloutCard job={job({ status: "awaiting_confirm", pause_detail: { wave: 0 }, items: [item({ status: "pending_confirm" })] })} highlighted={false} onChanged={() => {}} />);
    fireEvent.click(screen.getByTestId("setting-rollout-revert"));
    await waitFor(() => expect(api.revertRollout).toHaveBeenCalledWith("j1"));
  });

  it("shows the reason a roll-out stopped, and carries on only when it is not a failed take-back", () => {
    const { rerender } = render(<RolloutCard job={job({ status: "paused", pause_reason: "item_failed", pause_detail: { host: "fw-b" }, items: [item({ status: "failed", code: "error", params: { error: "X" } })] })} highlighted={false} onChanged={() => {}} />);
    expect(screen.getByTestId("setting-rollout-pause").textContent).toContain("settingRollout.pause.item_failed");
    expect(screen.getByRole("button", { name: "settingRollout.resume" })).toBeTruthy();
    rerender(<RolloutCard job={job({ status: "paused", pause_reason: "revert_failed", items: [item({ status: "revert_failed", code: "error" })] })} highlighted={false} onChanged={() => {}} />);
    expect(screen.queryByRole("button", { name: "settingRollout.resume" })).toBeNull();
    expect(screen.getByRole("button", { name: "settingRollout.cancel" })).toBeTruthy();
  });

  it("offers to take a finished roll-out back and tells when a request was refused", async () => {
    api.undoRollout.mockRejectedValue({ code: "SETTING_ROLLOUT_HOST_BUSY" });
    render(<RolloutCard job={job({ status: "done", items: [item({ status: "confirmed" })] })} highlighted={false} onChanged={() => {}} />);
    fireEvent.click(screen.getByTestId("setting-rollout-undo"));
    expect((await screen.findByRole("alert")).textContent).toBe("SETTING_ROLLOUT_HOST_BUSY");
  });

  it("locks the decisions without hosts.prepare", () => {
    held.missing = "hosts.prepare";
    render(<RolloutCard job={job({ status: "awaiting_confirm", pause_detail: { wave: 0 }, items: [item({ status: "pending_confirm" })] })} highlighted={false} onChanged={() => {}} />);
    expect((screen.getByTestId("setting-rollout-confirm") as HTMLButtonElement).disabled).toBe(true);
  });

  it("shows Cancelling with nothing to press, and says why a roll-out ended", () => {
    const view = render(<RolloutCard job={job({ status: "cancelling" })} highlighted={false} onChanged={() => {}} />);
    expect(screen.getByText("settingRollout.status.cancelling")).toBeInTheDocument();
    expect(screen.queryByTestId("setting-rollout-cancel")).toBeNull();
    view.unmount();
    for (const reason of ["cancelled", "reverted", "expired"] as const) {
      const again = render(<RolloutCard job={job({ status: "cancelled", end_reason: reason })} highlighted={false} onChanged={() => {}} />);
      expect(screen.getByTestId("setting-rollout-end").textContent).toBe(`fleetJob.endReason.${reason}`);
      again.unmount();
    }
    render(<RolloutCard job={job({ status: "done", end_reason: null })} highlighted={false} onChanged={() => {}} />);
    expect(screen.queryByTestId("setting-rollout-end")).toBeNull();
  });

  it("says so when there is nothing yet, and when the list cannot be loaded", async () => {
    api.listRollouts.mockResolvedValueOnce({ jobs: [] });
    const { unmount } = render(<SettingRolloutsPanel />);
    expect(await screen.findByText("settingRollout.empty")).toBeTruthy();
    unmount();
    api.listRollouts.mockRejectedValueOnce(new Error("x"));
    render(<SettingRolloutsPanel />);
    expect(await screen.findByTestId("setting-rollouts-failed")).toBeTruthy();
  });
});

describe("a draft is started from its card (U2, B3)", () => {
  const draft = () => job({ id: "d1", status: "draft", started_by: null, started_at: null, undo_of: "j0", items: [item({ status: "queued" })] });

  it("has Check and start; it shows the check, wants the risk ticked and starts the saved draft with the token and ticks of the check", async () => {
    const p = preview({ risks: [{ code: "tunable_boot_after_reboot", params: {} }], acknowledge: ["tunable_boot_after_reboot"], requires_acknowledgement: true });
    api.getRolloutPreview.mockResolvedValue(p);
    api.startRollout.mockResolvedValue(job({ id: "d1" }));
    const onChanged = vi.fn();
    render(<RolloutCard job={draft()} highlighted={false} onChanged={onChanged} />);
    fireEvent.click(screen.getByTestId("setting-rollout-check-start"));
    await screen.findByTestId("setting-rollout-preview");
    const go = screen.getByTestId("setting-rollout-start-go") as HTMLButtonElement;
    expect(go.disabled).toBe(true);
    fireEvent.click(screen.getByTestId("setting-ack-tunable_boot_after_reboot"));
    fireEvent.click(go);
    await waitFor(() => expect(api.startRollout).toHaveBeenCalledWith("d1", { preview_token: TOKEN, acknowledged_risks: ["tunable_boot_after_reboot"] }));
    await waitFor(() => expect(onChanged).toHaveBeenCalled());
  });

  it("does not start a check that is no longer current: it shows the new one", async () => {
    api.getRolloutPreview.mockResolvedValueOnce(preview()).mockResolvedValueOnce(preview({ token: "u".repeat(64) }));
    api.startRollout.mockResolvedValue(job({ id: "d1" }));
    render(<RolloutCard job={draft()} highlighted={false} onChanged={() => {}} />);
    fireEvent.click(screen.getByTestId("setting-rollout-check-start"));
    await screen.findByTestId("setting-rollout-preview");
    fireEvent.click(screen.getByTestId("setting-rollout-start-go"));
    await waitFor(() => expect(screen.getByRole("status").textContent).toBe("settingRollout.changed"));
    expect(api.startRollout).not.toHaveBeenCalled();
  });

  it("hands the start to the approval when one is needed, and is locked without hosts.operate", async () => {
    api.getRolloutPreview.mockResolvedValue(preview());
    approval.on = true;
    const onChanged = vi.fn();
    const { unmount } = render(<RolloutCard job={draft()} highlighted={false} onChanged={onChanged} />);
    fireEvent.click(screen.getByTestId("setting-rollout-check-start"));
    await screen.findByTestId("setting-rollout-preview");
    fireEvent.click(screen.getByTestId("setting-rollout-start-go"));
    await waitFor(() => expect(approval.asked).toBe(1));
    expect(api.startRollout).not.toHaveBeenCalled();
    unmount();
    held.missing = "hosts.operate";
    render(<RolloutCard job={draft()} highlighted={false} onChanged={() => {}} />);
    expect((screen.getByTestId("setting-rollout-check-start") as HTMLButtonElement).disabled).toBe(true);
  });

  it("asks before it deletes a draft", async () => {
    api.deleteRollout.mockResolvedValue(undefined);
    render(<RolloutCard job={draft()} highlighted={false} onChanged={() => {}} />);
    fireEvent.click(screen.getByTestId("setting-rollout-delete"));
    await waitFor(() => expect(api.deleteRollout).toHaveBeenCalledWith("d1"));      // the mocked confirmation answers yes; the text is settingRollout.deleteConfirm
  });
});

describe("the same finding of several firewalls is shown once (U21)", () => {
  it("groups by text and names the firewalls the text does not name", async () => {
    const { groupFindings, groupLabel } = await import("@/lib/findings");
    const items = [{ code: "r", host: "fw-a" }, { code: "r", host: "fw-b" }, { code: "n", host: "fw-c" }];
    const groups = groupFindings(items, (i) => (i.code === "r" ? "Restart needed" : `On fw-c only`));
    expect(groups.map(groupLabel)).toEqual(["Restart needed (fw-a, fw-b)", "On fw-c only"]);
  });
});


describe("1.47 R-C C2: a protected setting is not taken back, a draft that cannot start says why", () => {
  const done = (over: Partial<Rollout> = {}) => job({ status: "done", items: [item({ status: "confirmed" })], ...over });

  it("offers no Take back for a protected setting and says why next to a disabled button", () => {
    expect(canUndoRollout(done({ undo_protected: true }))).toBe(false);
    expect(undoWould(done({ undo_protected: true }))).toBe(true);
    render(<RolloutCard job={done({ undo_protected: true })} highlighted={false} onChanged={() => {}} />);
    expect(screen.queryByTestId("setting-rollout-undo")).toBeNull();
    const note = screen.getByTestId("setting-rollout-undo-protected");
    expect(within(note).getByRole("button")).toBeDisabled();
    expect(note.textContent).toContain("settingRollout.undoProtected");
  });

  it("still offers it for an ordinary setting", () => {
    render(<RolloutCard job={done({ undo_protected: false })} highlighted={false} onChanged={() => {}} />);
    expect(screen.getByTestId("setting-rollout-undo")).toBeTruthy();
    expect(screen.queryByTestId("setting-rollout-undo-protected")).toBeNull();
  });

  it("shows what the firewall holds as the old value of a draft item (not '- -> -')", () => {
    expect(itemBefore({ before: {}, expected: { tunable: "x", value: "250" } })).toEqual({ tunable: "x", value: "250" });
    expect(itemBefore({ before: { value: "1" }, expected: { value: "250" } })).toEqual({ value: "1" });
    const draft = job({ id: "d1", status: "draft", items: [item({ status: "queued", action: "del", expected: { tunable: "net.inet.ip.redirect", value: "0" }, send: {} })] });
    render(<RolloutCard job={draft} highlighted={false} onChanged={() => {}} />);
    expect(screen.getByTestId("setting-rollout-item-fw-b").textContent).toContain("0 → –");
  });

  it("names the reason next to a disabled start button: a block, nothing to do, boxes not ticked", async () => {
    expect(startBlock(preview(), [])).toBeNull();
    expect(startBlock(preview({ can_execute: false }), [])).toEqual({ kind: "nothing" });
    expect(startBlock(preview({ acknowledge: ["a"] }), [])).toEqual({ kind: "ticks" });
    expect(startBlock(preview({ acknowledge: ["a"] }), ["a"])).toBeNull();
    const block = { code: "tunable_ktls_protects_api", params: {} };
    expect(startBlock(preview({ can_execute: false, blocks: [block], acknowledge: ["a"] }), ["a"])).toEqual({ kind: "blocked", block });
    api.getRolloutPreview.mockResolvedValue(preview({ can_execute: false, blocks: [block], risks: [{ code: "r1", params: {} }], acknowledge: ["r1"] }));
    const draft = job({ id: "d1", status: "draft", started_by: null, undo_of: "j0", items: [item({ status: "queued" })] });
    render(<RolloutCard job={draft} highlighted={false} onChanged={() => {}} />);
    fireEvent.click(screen.getByTestId("setting-rollout-check-start"));
    await screen.findByTestId("setting-rollout-preview");
    expect((screen.getByTestId("setting-rollout-start-go") as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByTestId("setting-rollout-start-reason").textContent).toContain("settingRollout.cantStart.blocked");
    // the explanation of a protection rule is amber, not an error-red box
    const alert = screen.getAllByRole("alert").find((el) => el.className.includes("amber"));
    expect(alert).toBeTruthy();
  });

  it("asks for the ticks next to the start button while a risk is not ticked, and the reason is gone once it is", async () => {
    api.getRolloutPreview.mockResolvedValue(preview({ risks: [{ code: "r1", params: {} }], acknowledge: ["r1"], requires_acknowledgement: true }));
    const draft = job({ id: "d1", status: "draft", started_by: null, items: [item({ status: "queued" })] });
    render(<RolloutCard job={draft} highlighted={false} onChanged={() => {}} />);
    fireEvent.click(screen.getByTestId("setting-rollout-check-start"));
    await screen.findByTestId("setting-rollout-preview");
    expect(screen.getByTestId("setting-rollout-start-reason").textContent).toBe("settingRollout.cantStart.ticks");
    fireEvent.click(screen.getByTestId("setting-ack-r1"));
    expect(screen.queryByTestId("setting-rollout-start-reason")).toBeNull();
  });
});

describe("RV30: a take-back that is prepared is not offered a second time", () => {
  it("hides Take back and says it is prepared while a take-back of the roll-out waits as a draft", () => {
    const done = job({ status: "done", items: [item({ status: "confirmed" })], undo_pending: true });
    expect(canUndoRollout(done)).toBe(false);
    render(<RolloutCard job={done} highlighted={false} onChanged={() => {}} />);
    expect(screen.queryByTestId("setting-rollout-undo")).toBeNull();
    expect(screen.getByTestId("setting-rollout-undo-pending")).toHaveTextContent("settingRollout.undoPending");
  });
});

describe("1.47 U-T2 F1/F3/F7: long names wrap, the refusal stays in view, no firewall is preselected to copy from", () => {
  it("F1: the name of a monospace row wraps anywhere inside the narrow first column (it does not paint over the next column)", () => {
    const { container } = render(<FleetSettingsMatrix hosts={hosts} rows={[matrixRow({ name: "net.inet.icmp.icmplim", key: "tunable:net.inet.icmp.icmplim" })]} areas={["tunables"]} referenceId={null} lockedAccounts={false} masked={false} />);
    const name = [...container.querySelectorAll("th.sticky span")].find((s) => s.textContent === "net.inet.icmp.icmplim")!;
    expect(name.className).toContain("[overflow-wrap:anywhere]");
    expect(name.className).toContain("min-w-0");                       // a flex item otherwise keeps the width of its longest word
    expect(name.className).not.toContain("break-words");               // break-words does not shrink the min-content width, anywhere does
  });

  const dlg = (props: Partial<React.ComponentProps<typeof SettingRolloutDialog>> = {}) =>
    render(<SettingRolloutDialog kind="tunable" settingKey="net.inet.ip.redirect" label="x" mode="apply" hosts={hosts} holders={["a", "b"]} referenceId={null} onClose={vi.fn()} onDone={vi.fn()} {...props} />);

  it("F7: with several firewalls that have the setting and none the matrix compares against, nothing is preselected and Next waits", () => {
    dlg();
    const from = screen.getByTestId("setting-source-from") as HTMLSelectElement;
    expect(from.value).toBe("");
    expect(within(from).getByRole("option", { name: "settingRollout.source.choose" })).toBeTruthy();
    expect((screen.getByRole("button", { name: "settingRollout.next" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(from, { target: { value: "b" } });
    expect((screen.getByRole("button", { name: "settingRollout.next" }) as HTMLButtonElement).disabled).toBe(false);
    expect(within(from).queryByRole("option", { name: "settingRollout.source.choose" })).toBeNull();
  });

  it("F7: the firewall the matrix compares against, or the only one that has the setting, stays the default", () => {
    const { unmount } = dlg({ referenceId: "b" });
    expect((screen.getByTestId("setting-source-from") as HTMLSelectElement).value).toBe("b");
    unmount();
    dlg({ holders: ["a"] });
    expect((screen.getByTestId("setting-source-from") as HTMLSelectElement).value).toBe("a");
  });

  it("RV6: a firewall the check says does not have the setting is not offered again, and the refusal sits in a footer that stays in view on the second step too", async () => {
    api.previewRollout.mockRejectedValue({ code: "SETTING_REFERENCE_MISSING", params: { host: "fw-b", key: "k" } });
    dlg({ referenceId: "b" });
    fireEvent.click(screen.getByRole("button", { name: "settingRollout.next" }));
    expect(screen.getByTestId("setting-rollout-footer").className).toContain("sticky");              // the buttons of step 2 do not scroll away under a long error
    fireEvent.click(screen.getByTestId("setting-host-a"));
    fireEvent.click(screen.getByRole("button", { name: "settingRollout.toPreview" }));
    const line = await screen.findByTestId("setting-rollout-error");
    expect(line.textContent).toBe("SETTING_REFERENCE_MISSING");
    expect(line.parentElement).toBe(screen.getByTestId("setting-rollout-footer"));
    const from = screen.getByTestId("setting-source-from") as HTMLSelectElement;               // back on the choice: fw-b is gone from the list
    expect([...from.options].map((o) => o.textContent)).toEqual(["settingRollout.source.choose", "fw-a"]);
  });

  it("RV7 B5: a firewall whose newest backup is old is listed but cannot be chosen, with the reason; the fresh one stays the default", () => {
    const old = new Date(Date.now() - 5 * 24 * 3600_000).toISOString();
    dlg({ hosts: [hosts[0], { ...hosts[1], backup: { state: "ok", at: old } }], referenceId: "b" });
    const from = screen.getByTestId("setting-source-from") as HTMLSelectElement;
    const optionB = [...from.options].find((o) => o.value === "b")!;
    expect(optionB.disabled).toBe(true);
    expect(optionB.textContent).toContain("settingRollout.source.outdatedOption");
    expect([...from.options].find((o) => o.value === "a")!.disabled).toBe(false);
    expect(from.value).toBe("a");                                  // the compared-against firewall is outdated: it is not preselected, the only usable one is
    expect(screen.getByTestId("setting-source-outdated")).toBeTruthy();
  });

  it("RV7 B5: when every firewall that has the setting is outdated, 'copy from' is off and typing the value is the way, with the reason shown", () => {
    const old = new Date(Date.now() - 5 * 24 * 3600_000).toISOString();
    dlg({ hosts: hosts.map((h) => ({ ...h, backup: { state: "ok" as const, at: old } })) });
    expect((screen.getByTestId("setting-source-reference") as HTMLInputElement).disabled).toBe(true);
    expect((screen.getByTestId("setting-source-typed") as HTMLInputElement).checked).toBe(true);
    expect(screen.getByTestId("setting-source-outdated")).toBeTruthy();
  });

  async function toStart() {
    api.previewRollout.mockResolvedValue(preview());
    dlg({ holders: ["a"] });
    fireEvent.click(screen.getByRole("button", { name: "settingRollout.next" }));
    fireEvent.click(screen.getByTestId("setting-host-b"));
    fireEvent.click(screen.getByRole("button", { name: "settingRollout.toPreview" }));
    await screen.findByTestId("setting-rollout-preview");
  }

  it("F3: the buttons and the refusal sit in one footer that sticks to the bottom of the scrolled dialog, and the refusal is scrolled into view", async () => {
    const scrolled = vi.fn();
    Element.prototype.scrollIntoView = scrolled;
    await toStart();
    api.createRollout.mockRejectedValue(new Error("boom"));
    fireEvent.click(screen.getByRole("button", { name: "settingRollout.start" }));
    const line = await screen.findByTestId("setting-rollout-error");
    const footer = screen.getByTestId("setting-rollout-footer");
    expect(footer.className).toContain("sticky");
    expect(footer.className).toContain("bottom-0");
    expect(footer.contains(line)).toBe(true);
    await waitFor(() => expect(scrolled).toHaveBeenCalled());
  });

  it("F3: another roll-out that wrote the same firewalls between the check and the start is named, not 'nothing to change' in brackets", async () => {
    await toStart();
    api.createRollout.mockRejectedValue({ code: "NETWORK_CHANGE_BLOCKED", params: { reasons: "nothing_to_change" } });
    fireEvent.click(screen.getByRole("button", { name: "settingRollout.start" }));
    expect((await screen.findByTestId("setting-rollout-error")).textContent).toBe("settingRollout.nothingLeft");
  });
});
