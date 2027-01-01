import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { GuardedChangeOperation, GuardedChangeProtection } from "@/lib/api";

// Basic protection in the web interface: which protection is preselected, a proven rollback is not a failure, "keep" and
// "undo" on a waiting change, the start without a test profile, and where the old addresses lead.
const s = vi.hoisted(() => ({ keep: vi.fn(), abort: vi.fn(), start: vi.fn() }));
vi.mock("@/lib/api", () => ({
  api: {
    me: () => Promise.resolve({ authenticated: true, username: "x", role: "admin", permissions: ["guarded_change.read", "guarded_change.operate"] }),
    guardedChangeKeep: (id: string) => { s.keep(id); return Promise.resolve({}); },
    guardedChangeAbort: (id: string) => { s.abort(id); return Promise.resolve({}); },
    guardedChangeStart: (...a: unknown[]) => { s.start(...a); return Promise.resolve({ id: "op9" }); },
    guardedChangeInterfaces: () => Promise.resolve({ supported: true, interfaces: [] }),
    getHostNetwork: () => Promise.reject(new Error("no right")),
    getHostAliases: () => Promise.resolve([{ name: "srv", type: "host", content: "198.18.0.1" }]),
    guardedChangeStartNotes: () => Promise.resolve({ notes: [] }),
  },
}));
vi.mock("@/lib/approval", async (orig) => ({ ...(await orig<typeof import("@/lib/approval")>()), useApprovalSummary: () => ({ requires: () => false }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));

import { ChangeTab } from "@/components/guarded-change/ChangeTab";
import { defaultLevel, OutcomeBadges, resultKind } from "@/components/guarded-change/common";
import { OperationDetail } from "@/components/guarded-change/OperationDetail";
import { hostState } from "@/components/guarded-change/pages";
import { gcSection, legacyGuardedChangeTarget } from "@/lib/guardedChangeSubpages";
import { guardedChangeNavItem, navLabelKey } from "@/components/Nav";
import de from "@/lib/i18n/de.json";
import en from "@/lib/i18n/en.json";

const protection = (x: Partial<GuardedChangeProtection> = {}): GuardedChangeProtection => ({
  plugin: "ready", detail: null, plugin_version: "0.1.58", opnsense_version: "26.7.10", locked: false, default_profile_id: null,
  basic: { possible: true, blockers: [] }, full: { possible: false, blockers: ["no_profile"] }, ...x,
});
const op = (x: Partial<GuardedChangeOperation> = {}) => ({
  id: "op1", host_id: "h1", host_name: "fw1", level: "basic", state: "done", outcome: "rolled_back", change_state: "rolled_back", holds_lock: false,
  change: { op: "delete", uuid: "u" }, rule_uuid: "u", profile: { level: "basic", name: "" }, deadline_at: null, message: "Gestoppt", events: [], alerts: [],
  rollout_id: null, fw_state: "rolled_back", preflight: null, pretest: null, posttest: null, ...x,
}) as unknown as GuardedChangeOperation;

beforeEach(() => { s.keep.mockReset(); s.abort.mockReset(); s.start.mockReset(); document.body.replaceChildren(); });

describe("basic protection", () => {
  it("is preselected where no test profile works, with tests where one does", () => {
    expect(defaultLevel(protection(), false)).toBe("basic");
    expect(defaultLevel(protection({ full: { possible: true, blockers: [] } }), true)).toBe("full");
    expect(defaultLevel(null, true)).toBe("full");
    expect(defaultLevel(null, false)).toBe("basic");
  });

  it("shows a proven rollback as stopped and undone, never as a failure", () => {
    expect(resultKind(op())).toBe("undone");
    expect(resultKind(op({ outcome: "failed", change_state: "rolled_back" }))).toBe("undone");
    expect(resultKind(op({ outcome: "conflict", change_state: "conflict", holds_lock: true }))).toBe("attention");
    expect(resultKind(op({ outcome: "confirmed", change_state: "confirmed" }))).toBe("kept");
    expect(resultKind(op({ outcome: "refused", change_state: "not_applied" }))).toBe("nothing");
    render(<OutcomeBadges op={op({ outcome: "failed" })} />);
    expect(screen.getByText("guarded_change.outcome.rolled_back")).toBeTruthy();
    expect(screen.queryByText("guarded_change.outcome.failed")).toBeNull();
    render(<OperationDetail op={op()} readOnly={false} onChanged={() => {}} part="summary" />);
    expect(screen.getByTestId("gc-result-undone")).toBeTruthy();
  });

  it("does not say the heading twice when the server message opens with it", () => {
    render(<OperationDetail op={op({ message: "guarded_change.result_.undone. and the rest" })} readOnly={false} onChanged={() => {}} part="summary" />);
    expect(screen.getByTestId("gc-result-undone").textContent).toBe("guarded_change.result_.undoneand the rest");
  });

  it("offers keep and undo while the firewall waits", async () => {
    const changed = vi.fn();
    render(<OperationDetail op={op({ state: "awaiting_keep", outcome: null, change_state: "applied", holds_lock: true, deadline_at: new Date(Date.now() + 120000).toISOString() })}
      readOnly={false} onChanged={changed} part="summary" />);
    expect(screen.getByTestId("gc-keep")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "guarded_change.basic.keep" }));
    await waitFor(() => expect(s.keep).toHaveBeenCalledWith("op1"));
    await waitFor(() => expect(changed).toHaveBeenCalled());
    fireEvent.click(screen.getByRole("button", { name: "guarded_change.basic.undo" }));
    await waitFor(() => expect(s.abort).toHaveBeenCalledWith("op1"));
  });

  it("starts without a test profile: level and window, no profile", async () => {
    render(<ChangeTab hostId="h1" profiles={[]} disabled={false} readOnlyProfiles onStarted={() => {}} onProfilesChanged={() => {}} protection={protection()} />);
    fireEvent.change(screen.getByLabelText("guarded_change.ui.changeType"), { target: { value: "alias" } });
    const pick = await screen.findByLabelText("guarded_change.aliasToChange");
    await waitFor(() => expect(pick.querySelectorAll("option").length).toBe(2));
    fireEvent.change(pick, { target: { value: "srv" } });
    fireEvent.click(screen.getByRole("button", { name: "guarded_change.start" }));
    await waitFor(() => expect(s.start).toHaveBeenCalled());
    const body = s.start.mock.calls[0][1] as Record<string, unknown>;
    expect(body).toMatchObject({ level: "basic", window_seconds: 180, change: { type: "alias", name: "srv" } });
    expect("profile_id" in body).toBe(false);
    expect(screen.queryByRole("button", { name: "guarded_change.preview" })).toBeNull();
  });
});

describe("the step pages of a new change", () => {
  it("the last step sends the change that was entered before", async () => {
    const tab = (step: "details" | "review") => <ChangeTab hostId="h1" profiles={[]} disabled={false} readOnlyProfiles onStarted={() => {}}
      onProfilesChanged={() => {}} protection={protection()} step={step} onGo={() => {}} />;
    const page = render(<ChangeTab hostId="h1" profiles={[]} disabled={false} readOnlyProfiles onStarted={() => {}} onProfilesChanged={() => {}} protection={protection()} step="type" onGo={() => {}} />);
    fireEvent.click(screen.getByRole("button", { name: "guarded_change.opAlias" }));
    page.rerender(tab("details"));
    const pick = await screen.findByLabelText("guarded_change.aliasToChange");
    await waitFor(() => expect(pick.querySelectorAll("option").length).toBe(2));
    fireEvent.change(pick, { target: { value: "srv" } });
    page.rerender(tab("review"));
    fireEvent.click(screen.getByRole("button", { name: "guarded_change.start" }));
    await waitFor(() => expect(s.start).toHaveBeenCalled());
    expect(s.start.mock.calls[0][1]).toMatchObject({ level: "basic", change: { type: "alias", op: "set", name: "srv", content: ["198.18.0.1"] } });
  });
});

describe("Guarded Change addresses and the firewall list", () => {
  it("old links keep working", () => {
    expect(legacyGuardedChangeTarget("?host=h1&op=abc-123")).toBe("/guarded-change/history/abc-123");
    expect(legacyGuardedChangeTarget("?host=h1")).toBeNull();
    expect(legacyGuardedChangeTarget("?op=../../x")).toBeNull();
    expect(gcSection("/guarded-change/tests/new/interface")).toBe("tests");
    expect(gcSection("/guarded-change/history/x/evidence")).toBe("history");
    expect(gcSection("/guarded-change/setup/h1/check")).toBe("firewalls");
  });

  it("the menu entry has a name in both languages", () => {
    const key = navLabelKey(guardedChangeNavItem.href).replace("nav.items.", "");
    expect((de.nav.items as Record<string, string>)[key]).toBeTruthy();
    expect((en.nav.items as Record<string, string>)[key]).toBeTruthy();
  });

  it("one state and one action per firewall; an open operation and a lock come first", () => {
    expect(hostState("h1", protection({ plugin: "not_installed" }), []).action).toBe("install");
    expect(hostState("h1", protection({ plugin: "no_right" }), []).key).toBe("no_right");
    expect(hostState("h1", protection(), []).action).toBe("change");
    expect(hostState("h1", protection({ locked: true }), []).key).toBe("locked");
    expect(hostState("h1", protection(), [op({ state: "awaiting_keep", holds_lock: true })]).key).toBe("running");
    expect(hostState("h1", protection({ plugin: "unreachable" }), [op({ state: "done", holds_lock: true, outcome: "conflict" })]).key).toBe("attention");
  });
});
