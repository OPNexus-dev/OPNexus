import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// R22-4: the lifecycle of one rule (fields, own save with the version mark, conflict, retry, recertify, remove) and the dialog / editor section around it.
const m = vi.hoisted(() => ({ saveRuleLifecycle: vi.fn(), setRuleExpiry: vi.fn(), getRuleLifecycle: vi.fn(), recertifyRule: vi.fn(), retryRuleExpiry: vi.fn(), clearRuleLifecycle: vi.fn() }));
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

import type { RuleLifecycle } from "@/lib/api";
import { LifecycleEditorSection, RuleLifecycleDialog, RuleLifecyclePanel } from "@/components/RuleLifecyclePanel";
import { EMPTY_DRAFT } from "@/lib/ruleLifecycle";

const config = { reviewIntervalDays: 365, reviewWarnDays: 14, expiryWarnDays: 7 };
const lc = (over: Partial<RuleLifecycle> = {}): RuleLifecycle => ({
  rule_id: "r1", owner: "net-team", ticket: "CHG-1", review_on: "2027-03-01", reviewed_at: "2026-11-01T10:00:00Z", reviewed_by: "olivia", expires_at: null, auto_disable: false,
  expiry_state: "none", expiry_next_try: null, expiry_detail: null, updated_at: "2026-12-01T00:00:00Z", updated_by: "olivia", ...over,
});
const future = (hours: number) => new Date(Date.now() + hours * 3600_000).toISOString();
const err = (status: number, code: string, params: Record<string, string> = {}) => Object.assign(new Error(code), { status, code, params });

const panel = (lifecycle: RuleLifecycle | null, extra: Partial<React.ComponentProps<typeof RuleLifecyclePanel>> = {}) =>
  render(<RuleLifecyclePanel ruleId="r1" ruleName="Allow SSH" ruleAction="pass" lifecycle={lifecycle} config={config} {...extra} />);
const byKey = (key: string) => screen.getByLabelText(new RegExp(`^ruleLifecycle\\.field\\.${key}$`)) as HTMLInputElement;
const owner = () => byKey("owner");
const saveButton = () => screen.getByRole("button", { name: "ruleLifecycle.save" });

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  held.set = new Set(["policy.read", "policy.write", "policy.deploy", "policy.recertify"]);
  answers.confirm = true; answers.asked = []; shown.length = 0;
});

describe("the fields and the save", () => {
  it("opens with what is stored; Save stays grey until something is changed", () => {
    panel(lc());
    expect(owner().value).toBe("net-team");
    expect(byKey("ticket").value).toBe("CHG-1");
    expect(byKey("reviewOn").value).toBe("2027-03-01");
    expect(saveButton()).toBeDisabled();
    fireEvent.change(owner(), { target: { value: "other-team" } });
    expect(saveButton()).toBeEnabled();
    fireEvent.change(owner(), { target: { value: "net-team" } });
    expect(saveButton()).toBeDisabled();
  });

  it("saves with the version mark that was read and is clean again afterwards, showing who changed it last", async () => {
    m.saveRuleLifecycle.mockResolvedValue(lc({ owner: "other-team", updated_at: "2026-12-02T00:00:00Z", updated_by: "anna" }));
    const changed = vi.fn();
    panel(lc(), { onChanged: changed });
    fireEvent.change(owner(), { target: { value: "other-team" } });
    fireEvent.click(saveButton());
    await waitFor(() => expect(m.saveRuleLifecycle).toHaveBeenCalledTimes(1));
    expect(m.saveRuleLifecycle).toHaveBeenCalledWith("r1", { owner: "other-team", ticket: "CHG-1", review_on: "2027-03-01", expected_updated_at: "2026-12-01T00:00:00Z" });
    await waitFor(() => expect(saveButton()).toBeDisabled());
    expect(changed).toHaveBeenCalled();
    expect(shown).toContain("ruleLifecycle.saved");
    expect(screen.getByText(/ruleLifecycle\.lastChange .*anna/)).toBeInTheDocument();
  });

  it("a rule without any data starts with null as the version mark", async () => {
    m.saveRuleLifecycle.mockResolvedValue(lc({ owner: "x", updated_at: "2026-12-02T00:00:00Z" }));
    panel(null);
    expect(screen.getByText("ruleLifecycle.neverReviewed")).toBeInTheDocument();
    fireEvent.change(owner(), { target: { value: "x" } });
    fireEvent.click(saveButton());
    await waitFor(() => expect(m.saveRuleLifecycle).toHaveBeenCalled());
    expect(m.saveRuleLifecycle.mock.calls[0][1].expected_updated_at).toBeNull();
  });

  it("sets an expiry through its own route with the mark the first call returned", async () => {
    m.saveRuleLifecycle.mockResolvedValue(lc({ owner: "x", updated_at: "2026-12-02T00:00:00Z" }));
    m.setRuleExpiry.mockResolvedValue(lc({ owner: "x", updated_at: "2026-12-03T00:00:00Z", auto_disable: true, expires_at: future(48), expiry_state: "scheduled" }));
    panel(lc());
    fireEvent.change(owner(), { target: { value: "x" } });
    fireEvent.change(byKey("expiresAt"), { target: { value: "2099-01-01T10:00" } });
    fireEvent.click(screen.getByLabelText("ruleLifecycle.field.autoDisable"));
    fireEvent.click(saveButton());
    await waitFor(() => expect(m.setRuleExpiry).toHaveBeenCalledTimes(1));
    expect(m.setRuleExpiry.mock.calls[0][1]).toMatchObject({ auto_disable: true, expected_updated_at: "2026-12-02T00:00:00Z" });
    expect(m.setRuleExpiry.mock.calls[0][1].expires_at).toBe(new Date(2099, 0, 1, 10, 0).toISOString());
  });

  it("refuses before asking the server: the switch-off without a date, an expiry in the past", () => {
    panel(lc());
    fireEvent.click(screen.getByLabelText("ruleLifecycle.field.autoDisable"));
    expect(screen.getByRole("alert")).toHaveTextContent("ruleLifecycle.invalid.needsDate");
    expect(saveButton()).toBeDisabled();
    fireEvent.change(byKey("expiresAt"), { target: { value: "2020-01-01T10:00" } });
    expect(screen.getByRole("alert")).toHaveTextContent("ruleLifecycle.invalid.expiryPast");
    expect(saveButton()).toBeDisabled();
  });

  describe("V-11: the 5-minute minimum is checked in the form, with room for the whole-minute field", () => {
    const local = (iso: string) => { const d = new Date(iso); const p = (n: number) => String(n).padStart(2, "0"); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`; };
    beforeEach(() => { vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval"] }); vi.setSystemTime(new Date("2026-12-05T12:00:00Z")); });
    afterEach(() => vi.useRealTimers());

    it("an expiry only just 5 minutes ahead is refused inline, with the earliest time named", () => {
      panel(lc());
      fireEvent.change(byKey("expiresAt"), { target: { value: local("2026-12-05T12:05:00Z") } });
      expect(screen.getByRole("alert")).toHaveTextContent("ruleLifecycle.invalid.expiryPast");
      expect(screen.getByRole("alert")).toHaveTextContent('"time"');
      expect(saveButton()).toBeDisabled();
      fireEvent.change(byKey("expiresAt"), { target: { value: local("2026-12-05T12:06:00Z") } });
      expect(screen.queryByRole("alert")).toBeNull();
      expect(saveButton()).toBeEnabled();
    });

    it("the form moves on with the clock: a value that was far enough ahead is refused once the minutes have passed", () => {
      panel(lc());
      fireEvent.change(byKey("expiresAt"), { target: { value: local("2026-12-05T12:06:00Z") } });
      expect(saveButton()).toBeEnabled();
      act(() => { vi.advanceTimersByTime(30_000); });
      expect(screen.getByRole("alert")).toHaveTextContent("ruleLifecycle.invalid.expiryPast");
      expect(saveButton()).toBeDisabled();
    });

    it("a click on Save between two ticks asks the clock again and does not send a request the server would refuse", () => {
      panel(lc());
      fireEvent.change(byKey("expiresAt"), { target: { value: local("2026-12-05T12:06:00Z") } });
      vi.setSystemTime(new Date("2026-12-05T12:00:20Z"));      // no tick yet: the button still looks enabled
      expect(saveButton()).toBeEnabled();
      fireEvent.click(saveButton());
      expect(screen.getAllByText(/ruleLifecycle\.invalid\.expiryPast/).length).toBeGreaterThan(0);
      expect(m.setRuleExpiry).not.toHaveBeenCalled();
      expect(m.saveRuleLifecycle).not.toHaveBeenCalled();
    });
  });

  it("a failing second call keeps what the first one saved and says what went wrong", async () => {
    m.saveRuleLifecycle.mockResolvedValue(lc({ owner: "x", updated_at: "2026-12-02T00:00:00Z" }));
    m.setRuleExpiry.mockRejectedValue(err(422, "RULE_EXPIRY_IN_PAST"));
    panel(lc());
    fireEvent.change(owner(), { target: { value: "x" } });
    fireEvent.change(byKey("expiresAt"), { target: { value: "2099-01-01T10:00" } });
    fireEvent.click(saveButton());
    expect(await screen.findByText("err:RULE_EXPIRY_IN_PAST")).toBeInTheDocument();
    expect(owner().value).toBe("x");
    expect(saveButton()).toBeEnabled();        // only the expiry is still open
    m.setRuleExpiry.mockClear();
    m.setRuleExpiry.mockResolvedValue(lc({ updated_at: "2026-12-03T00:00:00Z" }));
    fireEvent.click(saveButton());
    await waitFor(() => expect(m.setRuleExpiry).toHaveBeenCalled());
    expect(m.saveRuleLifecycle).toHaveBeenCalledTimes(1);      // not sent a second time
    expect(m.setRuleExpiry.mock.calls[0][1].expected_updated_at).toBe("2026-12-02T00:00:00Z");
  });
});

describe("somebody else saved first (R23)", () => {
  it("shows who and when, keeps what was typed, and reloads on request", async () => {
    m.saveRuleLifecycle.mockRejectedValue(err(409, "RULE_LIFECYCLE_CHANGED", { by: "anna", at: "2026-12-02T08:00:00Z" }));
    m.getRuleLifecycle.mockResolvedValue(lc({ owner: "annas-team", updated_at: "2026-12-02T08:00:00Z", updated_by: "anna" }));
    panel(lc());
    fireEvent.change(owner(), { target: { value: "mine" } });
    fireEvent.click(saveButton());
    const notice = await screen.findByTestId("edit-conflict");
    expect(notice).toHaveTextContent("anna");
    expect(owner().value).toBe("mine");                       // typed text stays
    fireEvent.click(within(notice).getByRole("button", { name: "editConflict.reload" }));
    await waitFor(() => expect(owner().value).toBe("annas-team"));
    expect(screen.queryByTestId("edit-conflict")).toBeNull();
    expect(m.getRuleLifecycle).toHaveBeenCalledWith("r1");
  });

  it("a row that appeared meanwhile (the plain conflict code, nobody named) is a conflict as well", async () => {
    m.saveRuleLifecycle.mockRejectedValue(err(409, "EINTRAG_WURDE_INZWISCHEN_GEAENDERT_NEU_LADEN_UND_AENDERUNGEN_B5A5CE87"));
    panel(null);
    fireEvent.change(owner(), { target: { value: "mine" } });
    fireEvent.click(saveButton());
    expect(await screen.findByTestId("edit-conflict")).toBeInTheDocument();
  });

  it("another error is no conflict: the normal message", async () => {
    m.saveRuleLifecycle.mockRejectedValue(err(409, "RULE_LIFECYCLE_DISABLED"));
    panel(lc());
    fireEvent.change(owner(), { target: { value: "mine" } });
    fireEvent.click(saveButton());
    expect(await screen.findByText("err:RULE_LIFECYCLE_DISABLED")).toBeInTheDocument();
    expect(screen.queryByTestId("edit-conflict")).toBeNull();
  });
});

describe("rights", () => {
  it("without policy.deploy the expiry and the switch are locked, with the reason in a tooltip; owner stays editable", () => {
    held.set = new Set(["policy.read", "policy.write"]);
    panel(lc());
    expect(byKey("expiresAt")).toBeDisabled();
    expect(screen.getByLabelText("ruleLifecycle.field.autoDisable")).toBeDisabled();
    expect(owner()).toBeEnabled();
  });
  it("without policy.write owner, ticket and review date are locked; the expiry is not", () => {
    held.set = new Set(["policy.read", "policy.deploy"]);
    panel(lc());
    expect(owner()).toBeDisabled();
    expect(byKey("ticket")).toBeDisabled();
    expect(byKey("reviewOn")).toBeDisabled();
    expect(byKey("expiresAt")).toBeEnabled();
  });
  it("only an owner change is sent when the account may not deploy", async () => {
    held.set = new Set(["policy.read", "policy.write"]);
    m.saveRuleLifecycle.mockResolvedValue(lc({ owner: "x" }));
    panel(lc());
    fireEvent.change(owner(), { target: { value: "x" } });
    fireEvent.click(saveButton());
    await waitFor(() => expect(m.saveRuleLifecycle).toHaveBeenCalled());
    expect(m.setRuleExpiry).not.toHaveBeenCalled();
  });
  it("'mark as reviewed' needs policy.recertify, nothing else", () => {
    held.set = new Set(["policy.read"]);
    panel(lc());
    expect(screen.queryByRole("button", { name: "ruleLifecycle.recertify" })).toBeNull();
    held.set = new Set(["policy.read", "policy.recertify"]);
    panel(lc());
    expect(screen.getByRole("button", { name: "ruleLifecycle.recertify" })).toBeEnabled();
  });
  it("a block rule with the automatic switch-off carries the warning that the block is lifted", () => {
    panel(lc({ expires_at: future(48), auto_disable: true, expiry_state: "scheduled" }), { ruleAction: "block" });
    expect(screen.getByRole("note")).toHaveTextContent("ruleLifecycle.field.blockWarning");
  });
  it("no such warning for a pass rule or without the switch", () => {
    panel(lc({ expires_at: future(48), auto_disable: true, expiry_state: "scheduled" }), { ruleAction: "pass" });
    expect(screen.queryByRole("note")).toBeNull();
  });
});

describe("state of the automatic expiry", () => {
  const failed = (over: Partial<RuleLifecycle> = {}) => lc({ expires_at: "2026-12-01T10:00:00Z", auto_disable: true, expiry_state: "failed", expiry_detail: { code: "management_path", hosts: ["fw1"] }, ...over });

  it("shows the state and the reason as text, not as a code", () => {
    panel(failed({ expiry_state: "skipped" }));
    expect(screen.getByText("ruleLifecycle.state.skipped")).toBeInTheDocument();
    expect(screen.getByText(/ruleLifecycle\.reason\.management_path.*ruleLifecycle\.reason\.hosts.*fw1/)).toBeInTheDocument();
  });
  it("an unknown reason code is shown as it is", () => {
    panel(failed({ expiry_detail: { code: "something_new" } }));
    expect(screen.getByText(/ruleLifecycle\.reason\.other.*something_new/)).toBeInTheDocument();
  });
  it("'try again' for failed and skipped, with policy.deploy; the route answers with the new state", async () => {
    m.retryRuleExpiry.mockResolvedValue(failed({ expiry_state: "scheduled", expiry_detail: null }));
    panel(failed());
    fireEvent.click(screen.getByRole("button", { name: /ruleLifecycle\.retry/ }));
    await waitFor(() => expect(m.retryRuleExpiry).toHaveBeenCalledWith("r1"));
    await waitFor(() => expect(screen.queryByRole("button", { name: /ruleLifecycle\.retry/ })).toBeNull());
    expect(screen.getByText("ruleLifecycle.state.scheduled")).toBeInTheDocument();
    expect(shown).toContain("ruleLifecycle.retried");
  });
  it("'try again' is greyed out without policy.deploy and is not offered for other states", () => {
    held.set = new Set(["policy.read", "policy.write", "policy.recertify"]);
    panel(failed());
    expect(screen.getByRole("button", { name: /ruleLifecycle\.retry/ })).toBeDisabled();
    for (const state of ["scheduled", "done", "missed", "running"] as const) {
      document.body.replaceChildren();
      panel(failed({ expiry_state: state }));
      expect(screen.queryByRole("button", { name: /ruleLifecycle\.retry/ })).toBeNull();
    }
  });
  it("while the job works on the rule the expiry cannot be changed", () => {
    panel(failed({ expiry_state: "running" }));
    expect(byKey("expiresAt")).toBeDisabled();
    expect(screen.getByLabelText("ruleLifecycle.field.autoDisable")).toBeDisabled();
    expect(screen.getByRole("button", { name: "ruleLifecycle.clear" })).toBeDisabled();
  });
  it("no state line for a rule without automatic expiry", () => {
    panel(lc());
    expect(screen.queryByText(/ruleLifecycle\.state\./)).toBeNull();
  });
});

describe("mark as reviewed", () => {
  it("sends the comment, takes over the new date and keeps what else was typed", async () => {
    m.recertifyRule.mockResolvedValue(lc({ review_on: "2027-12-05", reviewed_at: "2026-12-05T09:00:00Z", reviewed_by: "me", updated_at: "2026-12-05T09:00:00Z" }));
    panel(lc());
    fireEvent.change(owner(), { target: { value: "typed" } });
    fireEvent.change(screen.getByLabelText("ruleLifecycle.recertifyComment"), { target: { value: " looked at it " } });
    fireEvent.click(screen.getByRole("button", { name: "ruleLifecycle.recertify" }));
    await waitFor(() => expect(m.recertifyRule).toHaveBeenCalledWith("r1", { comment: "looked at it" }));
    await waitFor(() => expect(byKey("reviewOn").value).toBe("2027-12-05"));
    expect(owner().value).toBe("typed");
    expect(shown[0]).toContain("ruleLifecycle.recertified");
    expect(screen.getByText(/ruleLifecycle\.lastReviewed .*me/)).toBeInTheDocument();
  });
  it("without a comment the body is empty", async () => {
    m.recertifyRule.mockResolvedValue(lc());
    panel(lc());
    fireEvent.click(screen.getByRole("button", { name: "ruleLifecycle.recertify" }));
    await waitFor(() => expect(m.recertifyRule).toHaveBeenCalledWith("r1", {}));
  });
  it("a refusal is shown", async () => {
    m.recertifyRule.mockRejectedValue(err(403, "PERMISSION_MISSING"));
    panel(lc());
    fireEvent.click(screen.getByRole("button", { name: "ruleLifecycle.recertify" }));
    expect(await screen.findByText("err:PERMISSION_MISSING")).toBeInTheDocument();
  });
});

describe("remove everything", () => {
  it("asks first, then sends the version mark; a cancelled question sends nothing", async () => {
    answers.confirm = false;
    m.clearRuleLifecycle.mockResolvedValue(lc({ owner: null, ticket: null, review_on: null, reviewed_at: null, reviewed_by: null, updated_at: null, updated_by: null }));
    panel(lc());
    fireEvent.click(screen.getByRole("button", { name: "ruleLifecycle.clear" }));
    await waitFor(() => expect(answers.asked).toHaveLength(1));
    expect(m.clearRuleLifecycle).not.toHaveBeenCalled();
    answers.confirm = true;
    fireEvent.click(screen.getByRole("button", { name: "ruleLifecycle.clear" }));
    await waitFor(() => expect(m.clearRuleLifecycle).toHaveBeenCalledWith("r1", "2026-12-01T00:00:00Z"));
    await waitFor(() => expect(owner().value).toBe(""));
    expect(screen.queryByRole("button", { name: "ruleLifecycle.clear" })).toBeNull();      // nothing stored any more
  });
  it("is not offered when nothing is stored", () => {
    panel(null);
    expect(screen.queryByRole("button", { name: "ruleLifecycle.clear" })).toBeNull();
  });
  it("taking away an automatic expiry needs policy.deploy, like setting it did", () => {
    held.set = new Set(["policy.read", "policy.write"]);
    panel(lc({ expires_at: future(48), auto_disable: true, expiry_state: "scheduled" }));
    expect(screen.getByRole("button", { name: "ruleLifecycle.clear" })).toBeDisabled();
    document.body.replaceChildren();
    panel(lc({ expires_at: future(48), auto_disable: false }));
    expect(screen.getByRole("button", { name: "ruleLifecycle.clear" })).toBeEnabled();
  });
});

describe("inside the rule editor", () => {
  it("the section is closed at first and has no form of its own (the editor's form is the only one)", () => {
    const { container } = render(
      <form><LifecycleEditorSection rule={{ id: "r1", description: "Allow SSH", lifecycle: lc() }} config={config} draft={EMPTY_DRAFT} onDraftChange={() => {}} action="pass" can={{ write: true, deploy: true }} /></form>,
    );
    const toggle = screen.getByRole("button", { name: /ruleLifecycle\.editor\.title/ });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByLabelText(/^ruleLifecycle\.field\.owner$/)).toBeNull();
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    expect(owner().value).toBe("net-team");
    expect(container.querySelectorAll("form")).toHaveLength(1);
    expect(saveButton()).toHaveAttribute("type", "button");
  });
  it("its own save works inside the surrounding form and does not submit it", async () => {
    m.saveRuleLifecycle.mockResolvedValue(lc({ owner: "x" }));
    const submitted = vi.fn((e: React.FormEvent) => e.preventDefault());
    render(<form onSubmit={submitted}><LifecycleEditorSection rule={{ id: "r1", description: "A", lifecycle: lc() }} config={config} draft={EMPTY_DRAFT} onDraftChange={() => {}} action="pass" can={{ write: true, deploy: true }} /></form>);
    fireEvent.click(screen.getByRole("button", { name: /ruleLifecycle\.editor\.title/ }));
    fireEvent.change(owner(), { target: { value: "x" } });
    fireEvent.click(saveButton());
    await waitFor(() => expect(m.saveRuleLifecycle).toHaveBeenCalled());
    expect(submitted).not.toHaveBeenCalled();
  });
  it("for a NEW rule only the fields are there, filled from and reporting to the editor's draft", () => {
    const onDraft = vi.fn();
    render(<LifecycleEditorSection rule={null} config={config} draft={{ ...EMPTY_DRAFT, owner: "me" }} onDraftChange={onDraft} action="pass" can={{ write: true, deploy: true }} />);
    fireEvent.click(screen.getByRole("button", { name: /ruleLifecycle\.editor\.title/ }));
    expect(screen.getByText("ruleLifecycle.editor.newNote")).toBeInTheDocument();
    expect(owner().value).toBe("me");
    expect(screen.queryByRole("button", { name: "ruleLifecycle.save" })).toBeNull();
    fireEvent.change(byKey("ticket"), { target: { value: "CHG-9" } });
    expect(onDraft).toHaveBeenCalledWith({ ...EMPTY_DRAFT, owner: "me", ticket: "CHG-9" });
  });
  it("after a failed second request the section opens with what was typed", () => {
    render(<LifecycleEditorSection rule={{ id: "r9", description: "New", lifecycle: null }} config={config} draft={EMPTY_DRAFT} onDraftChange={() => {}} seed={{ ...EMPTY_DRAFT, owner: "typed" }} action="pass" can={{ write: true, deploy: true }} />);
    expect(owner().value).toBe("typed");
    expect(saveButton()).toBeEnabled();
  });
});

describe("the dialog", () => {
  it("opens with what the caller knows, without a request", () => {
    render(<RuleLifecycleDialog rule={{ id: "r1", description: "Allow SSH", action: "pass" }} initial={lc()} config={config} onClose={() => {}} />);
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    expect(owner().value).toBe("net-team");
    expect(m.getRuleLifecycle).not.toHaveBeenCalled();
  });
  it("reads it when it does not know; a rule with nothing stored opens empty", async () => {
    m.getRuleLifecycle.mockResolvedValue(lc({ owner: null, ticket: null, review_on: null, reviewed_at: null, updated_at: null, updated_by: null }));
    render(<RuleLifecycleDialog rule={{ id: "r1", description: "Allow SSH", action: "pass" }} config={config} onClose={() => {}} />);
    await waitFor(() => expect(owner()).toBeInTheDocument());
    expect(owner().value).toBe("");
    expect(screen.queryByRole("button", { name: "ruleLifecycle.clear" })).toBeNull();
  });
  it("a failed read is an error message, not an empty form that could overwrite something", async () => {
    m.getRuleLifecycle.mockRejectedValue(err(409, "RULE_LIFECYCLE_DISABLED"));
    render(<RuleLifecycleDialog rule={{ id: "r1", description: "Allow SSH", action: "pass" }} config={config} onClose={() => {}} />);
    expect(await screen.findByText("err:RULE_LIFECYCLE_DISABLED")).toBeInTheDocument();
    expect(screen.queryByLabelText(/^ruleLifecycle\.field\.owner$/)).toBeNull();
  });
});
