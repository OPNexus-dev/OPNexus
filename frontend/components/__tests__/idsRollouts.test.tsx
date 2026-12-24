import { act, configure, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

configure({ asyncUtilTimeout: 1500 });

let held: string[];
let approvalsOn = false;
let search = "";
const replace = vi.fn();
const confirmAsk = vi.fn();
const list = vi.fn();
const preview = vi.fn();
const start = vi.fn();
const confirmWave = vi.fn();
const advance = vi.fn();
const resume = vi.fn();
const abort = vi.fn();
const remove = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: false }),
    listIdsRollouts: (...a: unknown[]) => list(...a),
    listIdsProfiles: () => Promise.resolve([]),
    idsRolloutPreview: (...a: unknown[]) => preview(...a),
    startIdsRollout: (...a: unknown[]) => start(...a),
    confirmIdsRollout: (...a: unknown[]) => confirmWave(...a),
    advanceIdsRollout: (...a: unknown[]) => advance(...a),
    resumeIdsRollout: (...a: unknown[]) => resume(...a),
    abortIdsRollout: (...a: unknown[]) => abort(...a),
    deleteIdsRollout: (...a: unknown[]) => remove(...a),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    approvalSummary: () => Promise.resolve({ enabled: approvalsOn, mode: approvalsOn ? "all" : "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => confirmAsk }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: replace, replace }), useSearchParams: () => new URLSearchParams(search), usePathname: () => "/ids/rollouts" }));

import IdsOverviewPage from "@/app/ids/page";
import IdsRolloutsPage from "@/app/ids/rollouts/page";
import { resetApprovalStore } from "@/lib/approval";
import type { IdsRolloutItem, IdsRolloutPreview, IdsRolloutView } from "@/lib/idsRollout";
import { forgetPermissions } from "@/lib/usePermissions";

const item = (over: Partial<IdsRolloutItem> = {}): IdsRolloutItem => ({
  id: "i1", host_id: "h1", host_name: "fw-a", wave: 0, position: 0, status: "queued", phase: null, started_at: null, finished_at: null, code: null, params: {}, attempts: 0,
  revert_deadline: null, deployment_status: null, observe_state: null, observe_elapsed: null, observe_seconds: null, observe_reason: null, deployment_deadline: null, ...over,
});
const job = (over: Partial<IdsRolloutView> = {}): IdsRolloutView => ({
  id: "j1", profile_id: "p1", profile_name: "Edge IPS", mode: "ips", risky: true, status: "draft", end_reason: null, pause_reason: null, pause_detail: null, current_wave: 0,
  waves: [{ index: 0, label: "Canary", soak_minutes: 30, host_ids: ["h1"] }, { index: 1, label: "Rest", soak_minutes: 0, host_ids: ["h2", "h3"] }],
  acknowledged_risks: [], created_by: "ann", created_at: "2026-12-01T10:00:00Z", started_by: null, started_at: null, finished_at: null, confirm_deadline: null, counts: {},
  items: [item(), item({ id: "i2", host_id: "h2", host_name: "fw-b", wave: 1, position: 1 }), item({ id: "i3", host_id: "h3", host_name: "fw-c", wave: 1, position: 2 })], ...over,
});
const plan = (over: Partial<IdsRolloutPreview> = {}): IdsRolloutPreview => ({
  token: "t".repeat(64), profile: { id: "p1", name: "Edge IPS" }, mode: "ips", risky: true,
  rows: [
    { host_id: "h1", host_name: "fw-a", cluster_name: null, wave: 0, position: 0, canary: true, blocks: [], risks: [] },
    { host_id: "h2", host_name: "fw-b", cluster_name: null, wave: 1, position: 1, canary: false, blocks: [], risks: [] },
  ],
  waves: [{ index: 0, label: "Canary", soak_minutes: 30, host_ids: ["h1"] }, { index: 1, label: "Rest", soak_minutes: 0, host_ids: ["h2"] }],
  blocks: [], risks: [], warnings: [], can_execute: true, requires_acknowledgement: false, acknowledge: [], needs_confirm_name: false, observe_seconds: 180,
  download_plan: [{ host_id: "h1", host_name: "fw-a", canary: true, enabled: true, hour: 1, minute: 0 }, { host_id: "h2", host_name: "fw-b", canary: false, enabled: true, hour: 3, minute: 10 }],
  download_bytes: 14 * 1024 * 1024, token_property: null, token_set: false, ...over,
});

const pending = (...states: IdsRolloutItem["observe_state"][]) => job({
  status: "awaiting_confirm", confirm_deadline: new Date(Date.now() + 9 * 60000).toISOString(),
  items: states.map((state, i) => item({ id: `i${i}`, host_id: `h${i}`, host_name: `fw-${i}`, status: "pending_confirm", observe_state: state, observe_elapsed: 45, observe_seconds: 180 })),
});

beforeEach(() => {
  forgetPermissions(); resetApprovalStore();
  held = ["hosts.read", "ids.write", "ids.deploy"];
  approvalsOn = false;
  search = "";
  for (const f of [replace, confirmAsk, list, preview, start, confirmWave, advance, resume, abort, remove]) f.mockReset();
  confirmAsk.mockResolvedValue(true);
  list.mockResolvedValue({ jobs: [job()] });
  preview.mockResolvedValue(plan());
  start.mockResolvedValue(job({ status: "running" }));
  confirmWave.mockResolvedValue(job());
  advance.mockResolvedValue(job());
  resume.mockResolvedValue(job());
  abort.mockResolvedValue(job());
  remove.mockResolvedValue(undefined);
});
afterEach(() => vi.useRealTimers());

describe("IDS roll-out page", () => {
  it("lists the roll-outs newest first and shows the one named in the address", async () => {
    search = "job=j1";
    list.mockResolvedValue({ jobs: [job({ id: "j0", profile_name: "Old", created_at: "2026-11-01T10:00:00Z" }), job({ id: "j1", profile_name: "Edge IPS" }), job({ id: "j2", profile_name: "Newest", created_at: "2026-12-05T10:00:00Z" })] });
    render(<IdsRolloutsPage />);
    const buttons = await screen.findAllByTestId(/ids-rollout-pick-/);
    expect(buttons.map((b) => b.getAttribute("data-testid"))).toEqual(["ids-rollout-pick-j2", "ids-rollout-pick-j1", "ids-rollout-pick-j0"]);
    expect(screen.getByTestId("ids-rollout-j1")).toBeInTheDocument();
    fireEvent.click(buttons[0]);
    expect(replace).toHaveBeenCalledWith("/ids/rollouts?job=j2");
    expect(await screen.findByTestId("ids-rollout-j2")).toBeInTheDocument();
  });

  it("shows the canary wave before the rest, each with its firewalls", async () => {
    render(<IdsRolloutsPage />);
    const waves = await screen.findByTestId("ids-rollout-waves");
    const first = within(waves).getAllByRole("listitem").filter((li) => li.getAttribute("data-testid")?.startsWith("ids-rollout-wave-"));
    expect(first.map((li) => li.getAttribute("data-testid"))).toEqual(["ids-rollout-wave-0", "ids-rollout-wave-1"]);
    expect(within(first[0]).getByText("Canary")).toBeInTheDocument();
    expect(within(first[0]).getByTestId("ids-rollout-item-fw-a")).toBeInTheDocument();
    expect(within(first[1]).getByTestId("ids-rollout-item-fw-b")).toBeInTheDocument();
    expect(within(first[1]).getByTestId("ids-rollout-item-fw-c")).toBeInTheDocument();
  });

  it("keeps Confirm wave shut while a firewall is still being checked, says why, and opens when all passed", async () => {
    list.mockResolvedValue({ jobs: [pending("passed", "running")] });
    render(<IdsRolloutsPage />);
    const button = await screen.findByRole("button", { name: "ids.rollout.confirmWave" });
    expect(button).toBeDisabled();
    expect(screen.getByTestId("ids-rollout-confirm-why")).toBeInTheDocument();
    const bar = within(screen.getByTestId("ids-rollout-progress-fw-1")).getByRole("progressbar");
    expect(bar).toHaveAttribute("aria-valuenow", "25");
    expect(screen.getByTestId("ids-rollout-countdown")).toHaveTextContent("ids.rollout.timeLeft");
  });

  it("confirms the wave once every check passed", async () => {
    list.mockResolvedValue({ jobs: [pending("passed", "passed")] });
    render(<IdsRolloutsPage />);
    const button = await screen.findByRole("button", { name: "ids.rollout.confirmWave" });
    await waitFor(() => expect(button).toBeEnabled());
    expect(screen.queryByTestId("ids-rollout-confirm-why")).toBeNull();
    fireEvent.click(button);
    await waitFor(() => expect(confirmWave).toHaveBeenCalledWith("j1"));
  });

  it("goes on with the next wave and shows the reason when the server says it is not ready", async () => {
    list.mockResolvedValue({ jobs: [job({ status: "paused", pause_reason: "wave_done", pause_detail: { wave: 0 }, current_wave: 1 })] });
    advance.mockRejectedValue(Object.assign(new Error("x"), { code: "IDS_WAVE_NOT_READY", params: { reason: "soak until 14:30 UTC" } }));
    render(<IdsRolloutsPage />);
    expect(await screen.findByTestId("ids-rollout-pause")).toHaveTextContent("ids.rollout.pause.wave_done");
    fireEvent.click(screen.getByRole("button", { name: "ids.rollout.advance" }));
    await waitFor(() => expect(advance).toHaveBeenCalledWith("j1"));
    expect(await screen.findByTestId("ids-rollout-error")).toHaveTextContent("errors.IDS_WAVE_NOT_READY");
  });

  it("R-C C8: the next-wave button is off while the waiting time runs, with the local time and a count; it is on once the time has passed", async () => {
    const until = new Date(Date.now() + 25 * 60000).toISOString();
    list.mockResolvedValue({ jobs: [job({ status: "paused", pause_reason: "wave_done", pause_detail: { wave: 0 }, current_wave: 1, advance_not_before: until })] });
    const { unmount } = render(<IdsRolloutsPage />);
    const wait = await screen.findByTestId("ids-rollout-advance-wait");
    expect(wait).toHaveTextContent("ids.rollout.advanceWait");
    expect(wait).toHaveTextContent("ids.rollout.advanceWaitLeft");
    expect(screen.getByRole("button", { name: "ids.rollout.advance" })).toBeDisabled();
    unmount();
    list.mockResolvedValue({ jobs: [job({ status: "paused", pause_reason: "wave_done", pause_detail: { wave: 0 }, current_wave: 1, advance_not_before: new Date(Date.now() - 60000).toISOString() })] });
    render(<IdsRolloutsPage />);
    await waitFor(() => expect(screen.getByRole("button", { name: "ids.rollout.advance" })).toBeEnabled());
    expect(screen.queryByTestId("ids-rollout-advance-wait")).toBeNull();
  });

  it("R-C C8: a not-ready answer about the waiting time goes away once that time has passed", async () => {
    const until = new Date(Date.now() + 1500).toISOString().replace(/\.\d+Z$/, "Z");
    list.mockResolvedValue({ jobs: [job({ status: "paused", pause_reason: "wave_done", pause_detail: { wave: 0 }, current_wave: 1 })] });
    advance.mockRejectedValue(Object.assign(new Error("x"), { code: "IDS_WAVE_NOT_READY", params: { reason: `soak until ${until}` } }));
    render(<IdsRolloutsPage />);
    fireEvent.click(await screen.findByRole("button", { name: "ids.rollout.advance" }));
    expect(await screen.findByTestId("ids-rollout-error")).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByTestId("ids-rollout-error")).toBeNull(), { timeout: 5000 });
  }, 10000);

  it("offers Try again and Abort after a failed firewall; Abort asks first and a refusal calls nothing", async () => {
    list.mockResolvedValue({ jobs: [job({ status: "paused", pause_reason: "item_failed" })] });
    render(<IdsRolloutsPage />);
    fireEvent.click(await screen.findByRole("button", { name: "ids.rollout.resume" }));
    await waitFor(() => expect(resume).toHaveBeenCalledWith("j1"));
    confirmAsk.mockResolvedValueOnce(false);
    fireEvent.click(screen.getByRole("button", { name: "ids.rollout.abort" }));
    await waitFor(() => expect(confirmAsk).toHaveBeenCalledWith("ids.rollout.abortAsk", { danger: true }));
    expect(abort).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "ids.rollout.abort" }));
    await waitFor(() => expect(abort).toHaveBeenCalledWith("j1"));
  });

  it("a running roll-out can only be aborted; a draft can be deleted", async () => {
    list.mockResolvedValue({ jobs: [job({ status: "running" })] });
    const view = render(<IdsRolloutsPage />);
    expect(await screen.findByRole("button", { name: "ids.rollout.abort" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "ids.rollout.confirmWave" })).toBeNull();
    view.unmount();
    list.mockResolvedValue({ jobs: [job()] });
    render(<IdsRolloutsPage />);
    fireEvent.click(await screen.findByRole("button", { name: "ids.rollout.deleteDraft" }));
    await waitFor(() => expect(remove).toHaveBeenCalledWith("j1"));
  });

  it("shows Cancelling with nothing to press and keeps asking while it is being stopped", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    list.mockResolvedValue({ jobs: [job({ status: "cancelling" })] });
    render(<IdsRolloutsPage />);
    expect(await screen.findByTestId("ids-rollout-status")).toHaveTextContent("ids.rollout.status.cancelling");
    expect(screen.getByTestId("ids-rollout-cancelling")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "ids.rollout.abort" })).toBeNull();
    const before = list.mock.calls.length;
    await act(async () => { await vi.advanceTimersByTimeAsync(5200); });
    expect(list.mock.calls.length).toBeGreaterThan(before);
  });

  it("does not ask again while nothing moves", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    list.mockResolvedValue({ jobs: [job({ status: "done" })] });
    render(<IdsRolloutsPage />);
    await screen.findByTestId("ids-rollout-j1");
    const before = list.mock.calls.length;
    await act(async () => { await vi.advanceTimersByTimeAsync(12000); });
    expect(list.mock.calls.length).toBe(before);
  });

  it("says why a roll-out ended", async () => {
    list.mockResolvedValue({ jobs: [job({ status: "cancelled", end_reason: "expired" })] });
    render(<IdsRolloutsPage />);
    expect(await screen.findByTestId("ids-rollout-end")).toHaveTextContent("fleetJob.endReason.expired");
  });

  it("locks the controls of an account without ids.deploy and without ids.write, with the lock text", async () => {
    held = ["hosts.read"];
    render(<IdsRolloutsPage />);
    expect(await screen.findAllByRole("group", { name: "permissionLock.label" })).not.toHaveLength(0);
    expect(screen.getByRole("button", { name: "ids.rollout.checkAndStart" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "ids.rollout.deleteDraft" })).toBeDisabled();
  });

  it("names the firewalls of a pair row by host_name so the presentation mode can stand in for them", async () => {
    const { maskResponse, setPresentationActive, resetPresentationForTests } = await import("@/lib/presentation");
    resetPresentationForTests();
    setPresentationActive(true);
    const masked = maskResponse({ jobs: [job({ items: [item({ host_name: "customer-fw-1" }), item({ id: "i2", host_id: "h2", host_name: "customer-fw-2", wave: 1 })] })] }) as { jobs: IdsRolloutView[] };
    resetPresentationForTests();
    expect(masked.jobs[0].items.map((i) => i.host_name).join(",")).not.toMatch(/customer/);
    list.mockResolvedValue(masked);
    render(<IdsRolloutsPage />);
    expect(await screen.findByTestId(`ids-rollout-item-${masked.jobs[0].items[0].host_name}`)).toBeInTheDocument();
  });
});

describe("IDS overview", () => {
  it("lists the roll-outs that move or wait with a link to them, and none that are over", async () => {
    list.mockResolvedValue({ jobs: [job({ id: "j1", status: "awaiting_confirm" }), job({ id: "j2", status: "done" })] });
    render(<IdsOverviewPage />);
    const line = await screen.findByTestId("ids-open-rollout-j1");
    expect(within(line).getByRole("link")).toHaveAttribute("href", "/ids/rollouts?job=j1");
    expect(screen.queryByTestId("ids-open-rollout-j2")).toBeNull();
  });
});

describe("check and start", () => {
  async function open() {
    render(<IdsRolloutsPage />);
    fireEvent.click(await screen.findByRole("button", { name: "ids.rollout.checkAndStart" }));
    return await screen.findByTestId("ids-rollout-review");
  }

  it("shows the waves in order, the canary marked, and the plan of the downloads", async () => {
    const dialog = await open();
    const waves = await within(dialog).findByTestId("ids-review-waves");
    const order = within(waves).getAllByTestId(/ids-review-wave-/).map((w) => w.getAttribute("data-testid"));
    expect(order).toEqual(["ids-review-wave-0", "ids-review-wave-1"]);
    expect(within(within(waves).getByTestId("ids-review-row-fw-a")).getByText("ids.plan.canary")).toBeInTheDocument();
    expect(within(dialog).getByTestId("ids-review-download")).toHaveTextContent("ids.rollout.review.download");
    const startButton = within(dialog).getByRole("button", { name: "ids.rollout.review.start" });
    await waitFor(() => expect(startButton).toBeEnabled());
    fireEvent.click(startButton);
    await waitFor(() => expect(start).toHaveBeenCalledWith("j1", { preview_token: "t".repeat(64), acknowledged_risks: [] }));
  });

  it("blocks stop the start and are shown on top with their host", async () => {
    preview.mockResolvedValue(plan({ can_execute: false, blocks: [{ code: "ids_host_busy", params: { what: "plugin" }, host: "fw-a" }] }));
    const dialog = await open();
    expect(await within(dialog).findByText(/network\.blocks\.ids_host_busy/)).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "ids.rollout.review.start" })).toBeDisabled();
  });

  it("every risk needs its tick", async () => {
    preview.mockResolvedValue(plan({ requires_acknowledgement: true, acknowledge: ["ids_new_drop"], risks: [{ code: "ids_new_drop", params: {}, host: "fw-a" }, { code: "ids_new_drop", params: {}, host: "fw-b" }] }));
    const dialog = await open();
    const startButton = await within(dialog).findByRole("button", { name: "ids.rollout.review.start" });
    expect(startButton).toBeDisabled();
    fireEvent.click(await within(dialog).findByTestId("ids-ack-ids_new_drop"));
    await waitFor(() => expect(startButton).toBeEnabled());
    fireEvent.click(startButton);
    await waitFor(() => expect(start).toHaveBeenCalledWith("j1", expect.objectContaining({ acknowledged_risks: ["ids_new_drop"] })));
  });

  it("the switch to IPS is a step of its own: a red frame, the typed profile name and the tick", async () => {
    preview.mockResolvedValue(plan({ needs_confirm_name: true, requires_acknowledgement: true, acknowledge: ["ids_mode_to_ips"], risks: [{ code: "ids_mode_to_ips", params: {}, host: "fw-a" }] }));
    const dialog = await open();
    const startButton = await within(dialog).findByRole("button", { name: "ids.rollout.review.start" });
    const step = await within(dialog).findByTestId("ids-ips-step");
    expect(step.className).toMatch(/border-red/);
    fireEvent.click(within(dialog).getByTestId("ids-ack-ids_mode_to_ips"));
    expect(startButton).toBeDisabled();                                              // ticked, but the name is missing
    const input = within(step).getByRole("textbox");
    fireEvent.change(input, { target: { value: "Edge" } });
    expect(startButton).toBeDisabled();
    expect(within(step).getByText("ids.review.nameMismatch")).toBeInTheDocument();
    fireEvent.change(input, { target: { value: "Edge IPS" } });
    await waitFor(() => expect(startButton).toBeEnabled());
    fireEvent.click(within(dialog).getByTestId("ids-ack-ids_mode_to_ips"));            // name typed, tick taken away again
    expect(startButton).toBeDisabled();
    fireEvent.click(within(dialog).getByTestId("ids-ack-ids_mode_to_ips"));
    await waitFor(() => expect(startButton).toBeEnabled());
    fireEvent.click(startButton);
    await waitFor(() => expect(start).toHaveBeenCalledWith("j1", { preview_token: "t".repeat(64), acknowledged_risks: ["ids_mode_to_ips"], confirm_name: "Edge IPS" }));
  });

  it("asks for an approval instead when the duty is on, and starts nothing itself", async () => {
    approvalsOn = true;
    held = [...held, "approvals.read"];
    const dialog = await open();
    expect(await within(dialog).findByRole("button", { name: "approvals.requestButton" })).toBeInTheDocument();
  });

  it("the start button carries the lock without ids.deploy", async () => {
    held = ["hosts.read", "ids.write"];
    render(<IdsRolloutsPage />);
    expect((await screen.findAllByRole("group", { name: "permissionLock.label" })).length).toBeGreaterThan(0);
    expect(screen.getByRole("button", { name: "ids.rollout.checkAndStart" })).toBeDisabled();
  });
});
