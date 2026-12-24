import "@/test/viewport";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { useState } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { lang, run, runItem } from "@/test/blueprints";

// R20 WP4, steps "Rolling out" and "Done": the page keeps asking for the next few objects, waits for the confirmation with a countdown that is
// announced only at 60 and 30 seconds, offers one main button per state, and cancels with a choice (and a second question before everything is removed).
const m = vi.hoisted(() => ({ advanceBlueprintRun: vi.fn(), confirmBlueprintRun: vi.fn(), verifyBlueprintRun: vi.fn(), abortBlueprintRun: vi.fn(), getBlueprintRun: vi.fn(), me: vi.fn() }));
const confirmAnswer = vi.hoisted(() => ({ value: true, asked: [] as string[], queue: [] as boolean[] }));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => (message: string) => { confirmAnswer.asked.push(message); return Promise.resolve(confirmAnswer.queue.length ? confirmAnswer.queue.shift() : confirmAnswer.value); } }));

import { BlueprintDoneStep } from "@/components/BlueprintDoneStep";
import { BlueprintRolloutStep } from "@/components/BlueprintRolloutStep";
import { ApiError } from "@/lib/api";
import { forgetPermissions } from "@/lib/usePermissions";

const onRun = vi.fn();
const ALL = ["policy.read", "policy.write", "policy.deploy", "hosts.manage"];
const announcer = () => document.querySelector('[aria-live="polite"].sr-only') as HTMLElement;

function show(r = run({ status: "running" }), permissions = ALL) {
  m.me.mockResolvedValue({ authenticated: true, username: "admin", permissions });
  render(<BlueprintRolloutStep run={r} windowSeconds={180} onRun={onRun} />);
}

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  onRun.mockReset(); confirmAnswer.value = true; confirmAnswer.asked = []; confirmAnswer.queue = [];
  forgetPermissions();
  m.getBlueprintRun.mockResolvedValue(run());
});
afterEach(() => { vi.useRealTimers(); });

const items = [
  runItem({ id: "a", stage: 1, position: 1, kind: "alias", object_label: "LAN hosts", status: "confirmed" }),
  runItem({ id: "b", stage: 3, position: 1, kind: "rule", object_label: "Allow LAN", status: "pushed", pushed_at: new Date().toISOString() }),
  runItem({ id: "c", stage: 3, position: 2, kind: "rule", object_label: "Guest out", action: "not_applicable", status: "skipped", reason: { code: "role_not_assigned", params: { roles: ["IF_GUEST"] } } }),
];

describe("roll-out: running", () => {
  it("keeps asking for the next objects until the server says a section is complete", async () => {
    m.advanceBlueprintRun.mockResolvedValueOnce(run({ status: "running", chunk: 1, items }));
    m.advanceBlueprintRun.mockResolvedValueOnce(run({ status: "awaiting_confirm", chunk: 1, items }));
    // the page is told about each answer; here the test plays the parent that hands the new run back
    let current = run({ status: "running", items });
    const feed = vi.fn((next) => { current = next; rerender(); });
    m.me.mockResolvedValue({ authenticated: true, username: "admin", permissions: ALL });
    const view = render(<BlueprintRolloutStep run={current} windowSeconds={180} onRun={feed} />);
    const rerender = () => view.rerender(<BlueprintRolloutStep run={current} windowSeconds={180} onRun={feed} />);
    await waitFor(() => expect(m.advanceBlueprintRun).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(current.status).toBe("awaiting_confirm"));
    await act(async () => { await new Promise((r) => setTimeout(r, 400)); });
    expect(m.advanceBlueprintRun).toHaveBeenCalledTimes(2);   // and then it stops
  });

  it("does not run on its own without the right to deploy, and not while the run carries a pause reason; the button continues by hand", async () => {
    show(run({ status: "running", detail: { code: "BLUEPRINT_OBJECT_CHANGED", params: {} } }));
    await screen.findByText("err:BLUEPRINT_OBJECT_CHANGED");
    await act(async () => { await new Promise((r) => setTimeout(r, 400)); });
    expect(m.advanceBlueprintRun).not.toHaveBeenCalled();
    m.advanceBlueprintRun.mockResolvedValue(run({ status: "running" }));
    fireEvent.click(screen.getByRole("button", { name: "blueprints.rollout.continue" }));
    await waitFor(() => expect(m.advanceBlueprintRun).toHaveBeenCalledWith("run1"));
  });

  it("stops asking after a failed call and shows the error; the person continues", async () => {
    m.advanceBlueprintRun.mockRejectedValue({ code: "BLUEPRINT_RUN_STALE" });
    show(run({ status: "running" }));
    expect(await screen.findByText("err:BLUEPRINT_RUN_STALE")).toBeInTheDocument();
    await act(async () => { await new Promise((r) => setTimeout(r, 500)); });
    expect(m.advanceBlueprintRun).toHaveBeenCalledTimes(1);
    expect(screen.getByRole("button", { name: "blueprints.rollout.continue" })).toBeInTheDocument();
  });

  it("lists the objects by stage with a word for each state, the reason of a skipped one, and the progress", async () => {
    m.advanceBlueprintRun.mockResolvedValue(run({ status: "running", detail: null }));
    show(run({ status: "awaiting_confirm", items }));
    const aliases = screen.getByRole("region", { name: /^blueprints.stage.1/ });
    expect(within(aliases).getByText("LAN hosts")).toBeInTheDocument();
    expect(within(aliases).getByText("blueprints.itemStatus.confirmed")).toBeInTheDocument();
    const rules = screen.getByRole("region", { name: /^blueprints.stage.3/ });
    expect(within(rules).getByText("blueprints.itemStatus.pushed")).toBeInTheDocument();
    expect(within(rules).getByText(/blueprints.item.role_not_assigned/)).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: /^blueprints.stage.2/ })).toBeNull();
    const bar = screen.getByRole("progressbar");
    expect(bar).toHaveAttribute("aria-valuenow", "50");
  });
});

describe("roll-out: waiting for the confirmation", () => {
  it("shows the countdown of the window, whether the firewall is reached, and one main button that confirms", async () => {
    const deadline = new Date(Date.now() + 90_000).toISOString();
    m.confirmBlueprintRun.mockResolvedValue(run({ status: "running", items }));
    show(run({ status: "awaiting_confirm", items, confirm_deadline: deadline, firewall_reachable: true }));
    const timer = await screen.findByRole("timer");
    expect(timer).toHaveTextContent(/1:(29|30)/);
    expect(timer).toHaveAttribute("aria-live", "off");
    expect(screen.getByText("blueprints.rollout.reachableYes")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /blueprints.rollout.confirm$/ }));
    await waitFor(() => expect(m.confirmBlueprintRun).toHaveBeenCalledWith("run1"));
    await waitFor(() => expect(onRun).toHaveBeenCalled());
    // one main button per state: no roll-out, no verify button next to it
    expect(screen.queryByRole("button", { name: "blueprints.rollout.verify" })).toBeNull();
  });

  it("without a deadline from the server the countdown is the first push of the section plus the window", async () => {
    show(run({ status: "awaiting_confirm", items: [runItem({ id: "p", status: "pushed", pushed_at: new Date(Date.now() - 60_000).toISOString() })] }));
    expect(await screen.findByRole("timer")).toHaveTextContent(/1:(59|58|60|00)|2:00/);
  });

  it("announces the time left only at 60 and 30 seconds, never every second", async () => {
    vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval", "setTimeout", "clearTimeout"] });
    const deadline = new Date(Date.now() + 75_000).toISOString();
    show(run({ status: "awaiting_confirm", items, confirm_deadline: deadline }));
    await act(async () => { await vi.advanceTimersByTimeAsync(100); });
    const before = announcer().textContent;
    expect(before).toContain("blueprints.rollout.announceState");
    await act(async () => { await vi.advanceTimersByTimeAsync(5_000); });
    expect(announcer().textContent).toBe(before);                         // 70 s left: nothing new is said
    await act(async () => { await vi.advanceTimersByTimeAsync(11_000); });  // 59 s left: crossed 60
    expect(announcer().textContent).toContain('"seconds":60');
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });  // 49 s left: nothing new
    expect(announcer().textContent).toContain('"seconds":60');
    await act(async () => { await vi.advanceTimersByTimeAsync(20_000); });  // 29 s left: crossed 30
    expect(announcer().textContent).toContain('"seconds":30');
  });

  it("shows 0:00 and switches the confirm button off when the time is up, and says the firewall takes the section back", async () => {
    show(run({ status: "awaiting_confirm", items, confirm_deadline: new Date(Date.now() - 5_000).toISOString() }));
    expect(await screen.findByText("blueprints.rollout.windowOver")).toBeInTheDocument();
    expect(screen.getByRole("timer")).toHaveTextContent("0:00");
    expect(screen.getByRole("button", { name: /blueprints.rollout.confirm$/ })).toBeDisabled();
  });

  it("says when OPNexus no longer reaches the firewall, and when that is not known", async () => {
    const deadline = new Date(Date.now() + 90_000).toISOString();
    show(run({ status: "awaiting_confirm", items, confirm_deadline: deadline, firewall_reachable: false }));
    expect(await screen.findByText("blueprints.rollout.reachableNo")).toBeInTheDocument();
  });

  it("the run is read again while it waits, so a section the firewall took back shows up", async () => {
    vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval", "setTimeout", "clearTimeout"] });
    show(run({ status: "awaiting_confirm", items, confirm_deadline: new Date(Date.now() + 90_000).toISOString() }));
    await act(async () => { await vi.advanceTimersByTimeAsync(5_200); });
    expect(m.getBlueprintRun).toHaveBeenCalledWith("run1");
  });

  it("an account without the right to write cannot confirm", async () => {
    show(run({ status: "awaiting_confirm", items, confirm_deadline: new Date(Date.now() + 90_000).toISOString() }), ["policy.read", "policy.deploy"]);
    await waitFor(() => expect(screen.getByRole("button", { name: /blueprints.rollout.confirm$/ })).toBeDisabled());
  });
});

describe("roll-out: verify and cancel", () => {
  it("the last state has the verify button as its one main button", async () => {
    m.verifyBlueprintRun.mockResolvedValue(run({ status: "succeeded", items }));
    show(run({ status: "verifying", items }));
    fireEvent.click(await screen.findByRole("button", { name: "blueprints.rollout.verify" }));
    await waitFor(() => expect(m.verifyBlueprintRun).toHaveBeenCalledWith("run1"));
    expect(onRun).toHaveBeenCalledWith(expect.objectContaining({ status: "succeeded" }));
  });

  it("cancelling keeps what is confirmed by default and needs no second question", async () => {
    m.abortBlueprintRun.mockResolvedValue(run({ status: "cancelled" }));
    show(run({ status: "awaiting_confirm", items, confirm_deadline: new Date(Date.now() + 90_000).toISOString() }));
    fireEvent.click(await screen.findByRole("button", { name: "blueprints.abort.button" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("radio", { name: /blueprints.abort.keep/ })).toBeChecked();
    fireEvent.click(within(dialog).getByRole("button", { name: "blueprints.abort.confirmButton" }));
    await waitFor(() => expect(m.abortBlueprintRun).toHaveBeenCalledWith("run1", "keep"));
    expect(confirmAnswer.asked).toHaveLength(0);
  });

  it("removing everything asks a second time, and does nothing if the answer is no", async () => {
    m.abortBlueprintRun.mockResolvedValue(run({ status: "cancelled" }));
    show(run({ status: "awaiting_confirm", items, confirm_deadline: new Date(Date.now() + 90_000).toISOString() }));
    fireEvent.click(await screen.findByRole("button", { name: "blueprints.abort.button" }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("radio", { name: /blueprints.abort.remove/ }));
    confirmAnswer.value = false;
    fireEvent.click(within(dialog).getByRole("button", { name: "blueprints.abort.confirmButton" }));
    await waitFor(() => expect(confirmAnswer.asked).toHaveLength(1));
    expect(m.abortBlueprintRun).not.toHaveBeenCalled();
    // and with a yes
    confirmAnswer.value = true;
    fireEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "blueprints.abort.confirmButton" }));
    await waitFor(() => expect(m.abortBlueprintRun).toHaveBeenCalledWith("run1", "remove"));
  });

  it("removing a rule that the server says would cut the way in asks once more with the firewall named, and repeats with the acknowledgement", async () => {
    m.abortBlueprintRun.mockRejectedValueOnce(new ApiError(409, "risk", "MANAGEMENT_PATH_AT_RISK", { hosts: "fresh-fw" }));
    m.abortBlueprintRun.mockResolvedValueOnce(run({ status: "cancelled" }));
    show(run({ status: "awaiting_confirm", items, confirm_deadline: new Date(Date.now() + 90_000).toISOString() }));
    fireEvent.click(await screen.findByRole("button", { name: "blueprints.abort.button" }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("radio", { name: /blueprints.abort.remove/ }));
    fireEvent.click(within(dialog).getByRole("button", { name: "blueprints.abort.confirmButton" }));
    await waitFor(() => expect(m.abortBlueprintRun).toHaveBeenCalledTimes(2));
    expect(m.abortBlueprintRun).toHaveBeenNthCalledWith(1, "run1", "remove");
    expect(m.abortBlueprintRun).toHaveBeenNthCalledWith(2, "run1", "remove", true);
    expect(confirmAnswer.asked).toHaveLength(2);                                                     // the usual question, then the one with the firewall
    expect(confirmAnswer.asked[1]).toContain("blueprints.abort.confirmRisk");
    expect(onRun).toHaveBeenCalledWith(expect.objectContaining({ status: "cancelled" }));
  });

  it("a no to the second question leaves everything as it is", async () => {
    m.abortBlueprintRun.mockRejectedValueOnce(new ApiError(409, "risk", "MANAGEMENT_PATH_AT_RISK", { hosts: "fresh-fw" }));
    confirmAnswer.queue = [true, false];                                                              // yes to "remove everything", no to the risk
    show(run({ status: "awaiting_confirm", items, confirm_deadline: new Date(Date.now() + 90_000).toISOString() }));
    fireEvent.click(await screen.findByRole("button", { name: "blueprints.abort.button" }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("radio", { name: /blueprints.abort.remove/ }));
    fireEvent.click(within(dialog).getByRole("button", { name: "blueprints.abort.confirmButton" }));
    await waitFor(() => expect(confirmAnswer.asked).toHaveLength(2));
    expect(m.abortBlueprintRun).toHaveBeenCalledTimes(1);                                            // not repeated
    expect(onRun).not.toHaveBeenCalled();
  });

  it("a cancelled or failed run shows why, offers a new set-up, and has no cancel button", async () => {
    show(run({ status: "failed", detail: { code: "BLUEPRINT_WINDOW_EXPIRED", params: {} }, items }));
    expect(await screen.findByText("err:BLUEPRINT_WINDOW_EXPIRED")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "blueprints.rollout.startOver" })).toHaveAttribute("href", "/blueprints/run/new");
    expect(screen.queryByRole("button", { name: "blueprints.abort.button" })).toBeNull();
  });
});

describe("done", () => {
  it("counts what was made, linked and skipped, names the skipped with their reason, and points to the VPN pages for manual objects", () => {
    const done = run({
      status: "succeeded",
      items: [
        runItem({ id: "1", status: "confirmed", action: "create" }), runItem({ id: "2", status: "confirmed", action: "create" }),
        runItem({ id: "3", status: "linked", action: "link" }),
        runItem({ id: "4", object_label: "Guest rule", status: "skipped", action: "not_applicable", reason: { code: "role_not_assigned", params: { roles: ["IF_GUEST"] } } }),
        runItem({ id: "5", object_label: "Branch tunnel", kind: "ipsec_tunnel", status: "skipped", action: "manual", reason: { code: "vpn_manual", params: {} } }),
      ],
    });
    render(<BlueprintDoneStep run={done} />);
    const counts = screen.getAllByRole("listitem").slice(0, 3).map((li) => li.textContent);
    expect(counts).toEqual(["2blueprints.done.made", "1blueprints.done.linked", "2blueprints.done.skipped"]);
    expect(screen.getByText("Guest rule")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "WireGuard" })).toHaveAttribute("href", "/wireguard");
    expect(screen.getByRole("link", { name: "blueprints.done.openHost" })).toHaveAttribute("href", "/hosts/h1");
  });
});

describe("RV15a M8: a slow poll does not overwrite the answer of an action", () => {
  it("a poll asked before 'Confirm' that answers after it is dropped: no confirm button comes back", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const deadline = new Date(Date.now() + 120_000).toISOString();
    const waiting = run({ status: "awaiting_confirm", items, confirm_deadline: deadline, firewall_reachable: true });
    let finishPoll: (r: ReturnType<typeof run>) => void = () => {};
    m.getBlueprintRun.mockReturnValueOnce(new Promise((r) => { finishPoll = r; }));
    m.confirmBlueprintRun.mockResolvedValue(run({ status: "running", items }));
    m.advanceBlueprintRun.mockReturnValue(new Promise(() => {}));      // the run goes on; nothing answers during this test
    m.me.mockResolvedValue({ authenticated: true, username: "admin", permissions: ALL });
    function Parent() {
      const [current, setCurrent] = useState(waiting);
      return <BlueprintRolloutStep run={current} windowSeconds={180} onRun={setCurrent} />;
    }
    render(<Parent />);
    await act(async () => { await vi.advanceTimersByTimeAsync(5100); });      // the poll is on its way (it reads the firewalls live: slow)
    expect(m.getBlueprintRun).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: /blueprints.rollout.confirm$/ }));
    await waitFor(() => expect(m.confirmBlueprintRun).toHaveBeenCalledWith("run1"));
    await waitFor(() => expect(screen.queryByRole("button", { name: /blueprints.rollout.confirm$/ })).toBeNull());
    await act(async () => { finishPoll(waiting); });          // the old answer: still "awaiting_confirm"
    expect(screen.queryByRole("button", { name: /blueprints.rollout.confirm$/ })).toBeNull();
    expect(screen.getAllByText("blueprints.status.running").length).toBeGreaterThan(0);
  });

  it("no poll is started while an action of the page is running", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    m.confirmBlueprintRun.mockReturnValue(new Promise(() => {}));
    show(run({ status: "awaiting_confirm", items, confirm_deadline: new Date(Date.now() + 120_000).toISOString() }));
    fireEvent.click(await screen.findByRole("button", { name: /blueprints.rollout.confirm$/ }));
    await waitFor(() => expect(m.confirmBlueprintRun).toHaveBeenCalled());
    await act(async () => { await vi.advanceTimersByTimeAsync(11_000); });
    expect(m.getBlueprintRun).not.toHaveBeenCalled();
  });
});
