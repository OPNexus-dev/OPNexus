import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import axe from "axe-core";
import { beforeEach, describe, expect, it, vi } from "vitest";

// R22-4, "on": the rules page with the rule lifecycle switched on: tab, chips, badges, row actions, bulk action, editor section.
const dep = (status: string) => ({ host_id: "h1", host_name: "fw1", status, revert_deadline: null, message: null });
const day = (offset: number) => new Date(Date.now() + offset * 86_400_000).toISOString().slice(0, 10);
const lifecycle = (rule: string, over: Record<string, unknown> = {}) => ({
  rule_id: rule, owner: null, ticket: null, review_on: null, reviewed_at: null, reviewed_by: null, expires_at: null, auto_disable: false, expiry_state: "none",
  expiry_next_try: null, expiry_detail: null, updated_at: "2026-12-01T00:00:00Z", updated_by: "olivia", ...over,
});
const mk = (id: string, name: string, over: Record<string, unknown> = {}) => ({
  id, description: name, interface: "lan", direction: "in", ipprotocol: "inet", protocol: "tcp", action: "pass", source_net: "any", source_port: null,
  destination_net: "10.0.0.0/8", destination_port: "443", enabled: true, log: false, placement: "end", created_at: "c", updated_at: `u-${id}`,
  target_host_ids: ["h1"], target_group_ids: [], workflow_state: "synced", lifecycle: null,
  workflow_counts: { targets: 1, active_targets: 1, changes: 0, pending: 0, errors: 0, retained: 0 }, effective_host_ids: ["h1"], deployments: [], ...over,
});
let rules: ReturnType<typeof mk>[];
let held: string[];
let governance: Record<string, unknown>;
let confirmAnswer = true;
const asked: string[] = [];
const shown: [string, string?][] = [];
const calls = { updateRule: vi.fn(), createRule: vi.fn(), saveRuleLifecycle: vi.fn(), setRuleExpiry: vi.fn(), recertifyRule: vi.fn(), ruleLifecycleReport: vi.fn() };

let pathname = "/rules";
let searchParams = new URLSearchParams();        // one object for as long as the URL does not change, as the real hook gives
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", setLanguage: () => {},
  errorMessage: (e: unknown) => `err:${(e as { code?: string }).code ?? (e as Error).message}`,
}));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("next/navigation", () => ({ usePathname: () => pathname, useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => searchParams }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => (text: string) => { asked.push(text); return Promise.resolve(confirmAnswer); } }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: (m: string, tone?: string) => shown.push([m, tone]) }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: !held.some((p) => /\.(write|prepare|operate|manage|deploy)$/.test(p)) }),
    listRules: () => Promise.resolve(rules),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw1", status: "online", enabled: true }]),
    listGroups: () => Promise.resolve([]),
    ruleUsage: () => Promise.resolve([]),
    getInterfaceRoles: () => Promise.resolve({ roles: [] }),
    getGovernance: () => Promise.resolve(governance),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    updateRule: (...a: unknown[]) => calls.updateRule(...a),
    createRule: (...a: unknown[]) => calls.createRule(...a),
    saveRuleLifecycle: (...a: unknown[]) => calls.saveRuleLifecycle(...a),
    setRuleExpiry: (...a: unknown[]) => calls.setRuleExpiry(...a),
    recertifyRule: (...a: unknown[]) => calls.recertifyRule(...a),
    ruleLifecycleReport: (...a: unknown[]) => calls.ruleLifecycleReport(...a),
  };
  const api = new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) });
  return { ...actual, api };
});

import { forgetRuleLifecycle } from "@/lib/ruleLifecycle";
import { forgetPermissions } from "@/lib/usePermissions";
import { setViewport } from "@/test/viewport";
import RulesPage from "../page";

const ON = { operators_may_deploy: true, require_deploy_comment: false, rule_lifecycle_enabled: true, rule_review_interval_days: 365, rule_review_warn_days: 14, rule_expiry_warn_days: 7 };
const ALL = ["hosts.read", "policy.read", "policy.write", "policy.deploy", "policy.recertify", "governance.read"];
const rowOf = (name: string) => screen.getByText(name).closest("[data-row-id]") as HTMLElement;
const menu = async (name: string) => { fireEvent.click(rowOf(name).querySelector('button[aria-haspopup="menu"]') as HTMLElement); };

async function ready(width = 1440) {
  setViewport(width, { coarse: width < 700 });
  render(<RulesPage />);
  await screen.findByText("Alpha");
  await waitFor(() => expect(screen.getByRole("link", { name: "rules.live" })).toBeInTheDocument());
}

beforeEach(() => {
  forgetPermissions(); forgetRuleLifecycle();
  document.body.replaceChildren();
  pathname = "/rules";
  searchParams = new URLSearchParams();
  localStorage.clear();
  held = ALL; governance = ON; confirmAnswer = true; asked.length = 0; shown.length = 0;
  rules = [
    mk("a", "Alpha", { lifecycle: lifecycle("a", { owner: "net-team", review_on: day(-30) }) }),                                            // review overdue
    mk("b", "Bravo", { lifecycle: lifecycle("b", { review_on: day(5), expires_at: new Date(Date.now() + 3 * 86_400_000).toISOString(), auto_disable: true, expiry_state: "scheduled" }) }),   // due + expires soon
    mk("c", "Charlie", { lifecycle: lifecycle("c", { expires_at: new Date(Date.now() - 86_400_000).toISOString(), auto_disable: true, expiry_state: "failed", expiry_detail: { code: "management_path" } }) }),   // problem
    mk("d", "Delta"),                                                                                                                         // nothing stored
  ];
  calls.updateRule = vi.fn(() => Promise.resolve({}));
  calls.createRule = vi.fn(() => Promise.resolve({ ...mk("new", "Brand new"), id: "new" }));
  calls.saveRuleLifecycle = vi.fn(() => Promise.resolve(lifecycle("new", { owner: "net-team", updated_at: "2026-12-05T00:00:00Z" })));
  calls.setRuleExpiry = vi.fn(() => Promise.resolve(lifecycle("new", { updated_at: "2026-12-06T00:00:00Z" })));
  calls.recertifyRule = vi.fn(() => Promise.resolve(lifecycle("a")));
  calls.ruleLifecycleReport = vi.fn(() => Promise.resolve({ filter: "all", generated_at: "x", total: 0, counts: { all: 0, review_due: 0, review_overdue: 0, expiring: 0, expired: 0, problem: 0, no_owner: 0 }, items: [] }));
});

describe("rule lifecycle on: list", () => {
  it("shows the tab, the badges of the rules that have data, and nothing for a rule without", async () => {
    await ready();
    expect(await screen.findByRole("link", { name: "ruleLifecycle.tab" })).toHaveAttribute("href", "/rules/lifecycle");
    const badge = (name: string) => within(rowOf(name)).queryByTestId("lifecycle-badges");
    expect(badge("Alpha")).toHaveTextContent("ruleLifecycle.badge.overdue");
    expect(badge("Bravo")).toHaveTextContent("ruleLifecycle.badge.due");
    expect(badge("Bravo")).toHaveTextContent("ruleLifecycle.badge.expiresOff");
    expect(badge("Charlie")).toHaveTextContent("ruleLifecycle.badge.expiry.failed");
    expect(badge("Delta")).toBeNull();
  });

  it("the chips count rules and narrow the list; a second click shows everything again", async () => {
    await ready();
    const chip = (key: string) => screen.getByRole("button", { name: new RegExp(`ruleLifecycle\\.chip\\.${key}$`) });
    expect(chip("review_due")).toHaveTextContent(/^2/);       // Alpha (overdue) and Bravo (due)
    expect(chip("expiring")).toHaveTextContent(/^1/);
    expect(chip("problem")).toHaveTextContent(/^1/);
    fireEvent.click(chip("problem"));
    expect(screen.queryByText("Alpha")).toBeNull();
    expect(screen.getByText("Charlie")).toBeInTheDocument();
    expect(chip("problem")).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(chip("problem"));
    expect(screen.getByText("Alpha")).toBeInTheDocument();
    fireEvent.click(chip("review_due"));
    expect(screen.queryByText("Charlie")).toBeNull();
    expect(screen.queryByText("Delta")).toBeNull();
    expect(screen.getByText("Alpha")).toBeInTheDocument();
    expect(screen.getByText("Bravo")).toBeInTheDocument();
  });

  it("when chip and search leave nothing, 'reset' also clears the chip", async () => {
    await ready();
    fireEvent.click(screen.getByRole("button", { name: /ruleLifecycle\.chip\.problem$/ }));
    fireEvent.change(screen.getByLabelText("rules.searchLabel"), { target: { value: "Alpha" } });
    expect(screen.queryByText("Alpha")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "rules.resetSelection" }));
    expect(screen.getByText("Alpha")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /ruleLifecycle\.chip\.problem$/ })).toHaveAttribute("aria-pressed", "false");
  });

  it("the row menu has the lifecycle dialog (also while a change waits for confirmation) and 'mark as reviewed'", async () => {
    rules[0] = mk("a", "Alpha", { workflow_state: "pending", deployments: [dep("pending")], lifecycle: lifecycle("a", { owner: "net-team" }) });
    await ready();
    await menu("Alpha");
    expect(within(rowOf("Alpha")).getByRole("button", { name: "rules.edit" })).toBeDisabled();       // the draft is locked ...
    fireEvent.click(await screen.findByRole("menuitem", { name: "ruleLifecycle.rowAction.open" }));       // ... the lifecycle is not
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByDisplayValue("net-team")).toBeInTheDocument();
    expect(within(dialog).getByRole("textbox", { name: /^ruleLifecycle\.field\.owner$/ })).toBeEnabled();
  });

  it("'mark as reviewed' asks first (name, interval), then sends one call and loads the list again", async () => {
    await ready();
    await menu("Alpha");
    fireEvent.click(await screen.findByRole("menuitem", { name: "ruleLifecycle.rowAction.recertify" }));
    await waitFor(() => expect(calls.recertifyRule).toHaveBeenCalledWith("a"));
    expect(asked[0]).toContain("Alpha");
    expect(asked[0]).toContain("365");
    expect(shown.some(([m]) => m.includes("ruleLifecycle.bulk.done"))).toBe(true);
  });

  it("a rule in the bulk selection: one 'mark as reviewed' call per rule", async () => {
    await ready();
    fireEvent.click(screen.getByRole("checkbox", { name: /rules\.bulk\.selectRule.*Alpha/ }));
    fireEvent.click(screen.getByRole("checkbox", { name: /rules\.bulk\.selectRule.*Bravo/ }));
    fireEvent.click(screen.getByRole("button", { name: /ruleLifecycle\.bulk\.recertify.*2/ }));
    await waitFor(() => expect(calls.recertifyRule).toHaveBeenCalledTimes(2));
    expect(calls.recertifyRule.mock.calls.map((c) => c[0])).toEqual(["a", "b"]);
  });

  it("a rule that fails is named and the others are still marked", async () => {
    calls.recertifyRule = vi.fn((id: string) => (id === "a" ? Promise.reject(Object.assign(new Error("x"), { status: 403, code: "PERMISSION_MISSING" })) : Promise.resolve({})));
    await ready();
    fireEvent.click(screen.getByRole("checkbox", { name: /rules\.bulk\.selectRule.*Alpha/ }));
    fireEvent.click(screen.getByRole("checkbox", { name: /rules\.bulk\.selectRule.*Bravo/ }));
    fireEvent.click(screen.getByRole("button", { name: /ruleLifecycle\.bulk\.recertify.*2/ }));
    await waitFor(() => expect(calls.recertifyRule).toHaveBeenCalledTimes(2));
    expect(await screen.findByText(/ruleLifecycle\.bulk\.failedSome.*Alpha/)).toBeInTheDocument();
  });

  it("answering no to the question sends nothing", async () => {
    confirmAnswer = false;
    await ready();
    await menu("Alpha");
    fireEvent.click(await screen.findByRole("menuitem", { name: "ruleLifecycle.rowAction.recertify" }));
    await waitFor(() => expect(asked).toHaveLength(1));
    expect(calls.recertifyRule).not.toHaveBeenCalled();
  });

  it("its own page shows the report", async () => {
    pathname = "/rules/lifecycle";
    render(<RulesPage />);
    await waitFor(() => expect(calls.ruleLifecycleReport).toHaveBeenCalledWith("all"));
    expect(await screen.findByTestId("lifecycle-report")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^rules\.new$/ })).toBeNull();     // the list's own actions are for the list
    expect(screen.getByRole("link", { name: "ruleLifecycle.tab" })).toHaveAttribute("aria-current", "page");
  });
});

describe("rights", () => {
  it("a reviewer (policy.recertify without policy.write) can mark as reviewed but not edit", async () => {
    held = ["hosts.read", "policy.read", "policy.recertify", "governance.read"];
    await ready();
    await menu("Alpha");
    expect(await screen.findByRole("menuitem", { name: "ruleLifecycle.rowAction.recertify" })).not.toHaveAttribute("aria-disabled", "true");
    expect(screen.getByRole("menuitem", { name: "rules.duplicateTitle" })).toHaveAttribute("aria-disabled", "true");
  });
  it("a role without policy.recertify sees the entry greyed out", async () => {
    held = ["hosts.read", "policy.read", "policy.write", "governance.read"];
    await ready();
    await menu("Alpha");
    expect(await screen.findByRole("menuitem", { name: "ruleLifecycle.rowAction.recertify" })).toHaveAttribute("aria-disabled", "true");
    fireEvent.click(screen.getByRole("checkbox", { name: /rules\.bulk\.selectRule.*Alpha/ }));
    expect(screen.queryByRole("button", { name: /ruleLifecycle\.bulk\.recertify/ })).toBeNull();
  });
  it("a role that can only read still sees the lifecycle (read only: every field greyed out)", async () => {
    held = ["hosts.read", "policy.read", "governance.read"];
    await ready();
    await menu("Alpha");
    fireEvent.click(await screen.findByRole("menuitem", { name: "ruleLifecycle.rowAction.open" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("textbox", { name: /^ruleLifecycle\.field\.owner$/ })).toBeDisabled();
    expect(within(dialog).queryByRole("button", { name: "ruleLifecycle.recertify" })).toBeNull();
  });
});

describe("rule editor", () => {
  const openNew = async () => {
    await ready();
    fireEvent.click(screen.getAllByRole("button", { name: /^rules\.new$/ })[0]);
    await screen.findByRole("button", { name: /rules\.saveDraft/ });
    // A new rule has no source and destination until they are chosen (1.48 S3).
    for (const field of [/natReview\.field\.source/, /natReview\.field\.destination/]) fireEvent.change(screen.getByRole("textbox", { name: field }), { target: { value: "any" } });
  };

  it("has the section 'Lifecycle', closed at first", async () => {
    await openNew();
    const toggle = screen.getByRole("button", { name: /ruleLifecycle\.editor\.title/ });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    fireEvent.click(toggle);
    expect(screen.getByRole("textbox", { name: /^ruleLifecycle\.field\.owner$/ })).toBeInTheDocument();
  });

  it("a new rule: the rule is created first, then its lifecycle with the new id", async () => {
    await openNew();
    fireEvent.change(screen.getByPlaceholderText("rules.descriptionPlaceholder"), { target: { value: "Brand new" } });
    fireEvent.click(screen.getByRole("button", { name: /ruleLifecycle\.editor\.title/ }));
    fireEvent.change(screen.getByRole("textbox", { name: /^ruleLifecycle\.field\.owner$/ }), { target: { value: "net-team" } });
    fireEvent.click(screen.getByRole("button", { name: /rules\.saveDraft/ }));
    await waitFor(() => expect(calls.saveRuleLifecycle).toHaveBeenCalledTimes(1));
    expect(calls.createRule).toHaveBeenCalledTimes(1);
    expect(calls.createRule.mock.calls[0][0]).not.toHaveProperty("owner");
    expect(calls.createRule.mock.calls[0][0]).not.toHaveProperty("lifecycle");
    expect(calls.saveRuleLifecycle).toHaveBeenCalledWith("new", { owner: "net-team", ticket: null, review_on: null, expected_updated_at: null });
    expect(calls.setRuleExpiry).not.toHaveBeenCalled();
    await waitFor(() => expect(screen.queryByRole("button", { name: /rules\.saveDraft/ })).toBeNull());      // the dialog closed
  });

  it("an untouched section costs no second request", async () => {
    await openNew();
    fireEvent.change(screen.getByPlaceholderText("rules.descriptionPlaceholder"), { target: { value: "Plain" } });
    fireEvent.click(screen.getByRole("button", { name: /rules\.saveDraft/ }));
    await waitFor(() => expect(calls.createRule).toHaveBeenCalledTimes(1));
    expect(calls.saveRuleLifecycle).not.toHaveBeenCalled();
    expect(calls.setRuleExpiry).not.toHaveBeenCalled();
  });

  it("when the lifecycle cannot be stored the rule stays, the dialog stays open and says so, with what was typed", async () => {
    calls.saveRuleLifecycle = vi.fn(() => Promise.reject(Object.assign(new Error("x"), { status: 422, code: "RULE_REVIEW_IN_PAST" })));
    await openNew();
    fireEvent.change(screen.getByPlaceholderText("rules.descriptionPlaceholder"), { target: { value: "Brand new" } });
    fireEvent.click(screen.getByRole("button", { name: /ruleLifecycle\.editor\.title/ }));
    fireEvent.change(screen.getByRole("textbox", { name: /^ruleLifecycle\.field\.owner$/ }), { target: { value: "net-team" } });
    fireEvent.click(screen.getByRole("button", { name: /rules\.saveDraft/ }));
    expect(await screen.findByText(/ruleLifecycle\.editor\.createdButFailed.*err:RULE_REVIEW_IN_PAST/)).toBeInTheDocument();
    expect(calls.createRule).toHaveBeenCalledTimes(1);
    expect(screen.getByRole("textbox", { name: /^ruleLifecycle\.field\.owner$/ })).toHaveValue("net-team");
    // the section now belongs to the created rule: its own save, no second creation
    expect(screen.getByRole("button", { name: "ruleLifecycle.save" })).toBeEnabled();
    calls.saveRuleLifecycle = vi.fn(() => Promise.resolve(lifecycle("new", { owner: "net-team" })));
    fireEvent.click(screen.getByRole("button", { name: "ruleLifecycle.save" }));
    await waitFor(() => expect(calls.saveRuleLifecycle).toHaveBeenCalledWith("new", expect.objectContaining({ owner: "net-team", expected_updated_at: null })));
    expect(calls.createRule).toHaveBeenCalledTimes(1);
  });

  it("an existing rule: the panel with its own save; saving the rule does not send the lifecycle with it", async () => {
    await ready();
    fireEvent.click(within(rowOf("Alpha")).getByRole("button", { name: "rules.edit" }));
    await screen.findByRole("button", { name: /rules\.saveDraft/ });
    fireEvent.click(screen.getByRole("button", { name: /ruleLifecycle\.editor\.title/ }));
    const owner = screen.getByRole("textbox", { name: /^ruleLifecycle\.field\.owner$/ });
    expect(owner).toHaveValue("net-team");
    fireEvent.change(screen.getByPlaceholderText("rules.descriptionPlaceholder"), { target: { value: "Alpha 2" } });
    fireEvent.click(screen.getByRole("button", { name: /rules\.saveDraft/ }));
    await waitFor(() => expect(calls.updateRule).toHaveBeenCalledTimes(1));
    expect(calls.updateRule.mock.calls[0][0]).toBe("a");
    expect(calls.updateRule.mock.calls[0][1]).not.toHaveProperty("lifecycle");
    expect(calls.updateRule.mock.calls[0][2]).toBe("u-a");        // the rule's own version mark, untouched by the lifecycle
    expect(calls.saveRuleLifecycle).not.toHaveBeenCalled();
  });

  it("typed lifecycle fields are saved with the rule (first the lifecycle, then the rule) and a note says so while they are unsaved", async () => {
    calls.saveRuleLifecycle = vi.fn(() => Promise.resolve(lifecycle("a", { owner: "other" })));
    await ready();
    fireEvent.click(within(rowOf("Alpha")).getByRole("button", { name: "rules.edit" }));
    await screen.findByRole("button", { name: /rules\.saveDraft/ });
    fireEvent.click(screen.getByRole("button", { name: /ruleLifecycle\.editor\.title/ }));
    expect(screen.queryByTestId("lifecycle-dirty")).toBeNull();
    fireEvent.change(screen.getByRole("textbox", { name: /^ruleLifecycle\.field\.owner$/ }), { target: { value: "other" } });
    expect(screen.getByTestId("lifecycle-dirty")).toHaveTextContent("ruleLifecycle.editor.dirtyNote");
    fireEvent.change(screen.getByPlaceholderText("rules.descriptionPlaceholder"), { target: { value: "Alpha 2" } });
    fireEvent.click(screen.getByRole("button", { name: /rules\.saveDraft/ }));
    await waitFor(() => expect(calls.updateRule).toHaveBeenCalledTimes(1));
    expect(calls.saveRuleLifecycle).toHaveBeenCalledTimes(1);
    expect(calls.saveRuleLifecycle.mock.calls[0][1].expected_updated_at).toBe("2026-12-01T00:00:00Z");
    expect(calls.saveRuleLifecycle.mock.invocationCallOrder[0]).toBeLessThan(calls.updateRule.mock.invocationCallOrder[0]);
  });

  it("only the lifecycle typed: Save is enabled, stores the lifecycle and sends nothing of the rule", async () => {
    calls.saveRuleLifecycle = vi.fn(() => Promise.resolve(lifecycle("a", { owner: "other" })));
    await ready();
    fireEvent.click(within(rowOf("Alpha")).getByRole("button", { name: "rules.edit" }));
    await screen.findByRole("button", { name: /rules\.saveDraft/ });
    expect(screen.getByRole("button", { name: /rules\.saveDraft/ })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: /ruleLifecycle\.editor\.title/ }));
    fireEvent.change(screen.getByRole("textbox", { name: /^ruleLifecycle\.field\.owner$/ }), { target: { value: "other" } });
    await waitFor(() => expect(screen.getByRole("button", { name: /rules\.saveDraft/ })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: /rules\.saveDraft/ }));
    await waitFor(() => expect(calls.saveRuleLifecycle).toHaveBeenCalledTimes(1));
    expect(calls.updateRule).not.toHaveBeenCalled();
    await waitFor(() => expect(screen.queryByRole("button", { name: /rules\.saveDraft/ })).toBeNull());      // the editor closed
  });

  it("when the typed lifecycle cannot be stored the rule is not saved either and the editor says so", async () => {
    calls.saveRuleLifecycle = vi.fn(() => Promise.reject(Object.assign(new Error("x"), { status: 422, code: "RULE_REVIEW_IN_PAST" })));
    await ready();
    fireEvent.click(within(rowOf("Alpha")).getByRole("button", { name: "rules.edit" }));
    await screen.findByRole("button", { name: /rules\.saveDraft/ });
    fireEvent.click(screen.getByRole("button", { name: /ruleLifecycle\.editor\.title/ }));
    fireEvent.change(screen.getByRole("textbox", { name: /^ruleLifecycle\.field\.owner$/ }), { target: { value: "other" } });
    fireEvent.click(screen.getByRole("button", { name: /rules\.saveDraft/ }));
    expect(await screen.findByText("ruleLifecycle.editor.notSavedWithDraft")).toBeInTheDocument();
    expect(calls.updateRule).not.toHaveBeenCalled();
  });

  it("its own save carries the lifecycle's version mark, not the rule's", async () => {
    await ready();
    fireEvent.click(within(rowOf("Alpha")).getByRole("button", { name: "rules.edit" }));
    await screen.findByRole("button", { name: /rules\.saveDraft/ });
    fireEvent.click(screen.getByRole("button", { name: /ruleLifecycle\.editor\.title/ }));
    fireEvent.change(screen.getByRole("textbox", { name: /^ruleLifecycle\.field\.owner$/ }), { target: { value: "other" } });
    fireEvent.click(screen.getByRole("button", { name: "ruleLifecycle.save" }));
    await waitFor(() => expect(calls.saveRuleLifecycle).toHaveBeenCalledTimes(1));
    expect(calls.saveRuleLifecycle.mock.calls[0][1].expected_updated_at).toBe("2026-12-01T00:00:00Z");
    expect(calls.updateRule).not.toHaveBeenCalled();
  });

  it("a duplicate starts with an empty lifecycle (owner and expiry are not copied)", async () => {
    await ready();
    await menu("Alpha");
    fireEvent.click(await screen.findByRole("menuitem", { name: "rules.duplicateTitle" }));
    await screen.findByRole("button", { name: /rules\.saveDraft/ });
    fireEvent.click(screen.getByRole("button", { name: /ruleLifecycle\.editor\.title/ }));
    expect(screen.getByRole("textbox", { name: /^ruleLifecycle\.field\.owner$/ })).toHaveValue("");
  });
});

describe("editor, second opening", () => {
  it("what was typed for a new rule that was never saved does not show up in the next editor", async () => {
    await ready();
    fireEvent.click(screen.getAllByRole("button", { name: /^rules\.new$/ })[0]);
    await screen.findByRole("button", { name: /rules\.saveDraft/ });
    fireEvent.click(screen.getByRole("button", { name: /ruleLifecycle\.editor\.title/ }));
    fireEvent.change(screen.getByRole("textbox", { name: /^ruleLifecycle\.field\.owner$/ }), { target: { value: "typed and abandoned" } });
    fireEvent.click(screen.getByRole("button", { name: "common.cancel" }));
    await waitFor(() => expect(screen.queryByRole("button", { name: /rules\.saveDraft/ })).toBeNull());
    await menu("Alpha");
    fireEvent.click(await screen.findByRole("menuitem", { name: "rules.duplicateTitle" }));
    await screen.findByRole("button", { name: /rules\.saveDraft/ });
    fireEvent.click(screen.getByRole("button", { name: /ruleLifecycle\.editor\.title/ }));
    expect(screen.getByRole("textbox", { name: /^ruleLifecycle\.field\.owner$/ })).toHaveValue("");
  });
});

describe("on a phone", () => {
  it("each card carries its badges and the actions of the row", async () => {
    await ready(390);
    const card = rowOf("Alpha");
    expect(within(card).getByTestId("lifecycle-badges")).toHaveTextContent("ruleLifecycle.badge.overdue");
    expect(within(rowOf("Charlie")).getByTestId("lifecycle-badges")).toHaveTextContent("ruleLifecycle.badge.expiry.failed");
    expect(within(card).getByRole("button", { name: "rules.edit" })).toBeInTheDocument();
    fireEvent.click(card.querySelector('button[aria-haspopup="menu"]') as HTMLElement);
    expect(await screen.findByRole("menuitem", { name: "ruleLifecycle.rowAction.open" })).toBeInTheDocument();
  });
  it("the chips are there and filter", async () => {
    await ready(390);
    fireEvent.click(screen.getByRole("button", { name: /ruleLifecycle\.chip\.problem$/ }));
    expect(screen.queryByText("Alpha")).toBeNull();
    expect(screen.getByText("Charlie")).toBeInTheDocument();
  });
});

describe("the older card layout", () => {
  it("shows the badges and a button for the lifecycle as well", async () => {
    localStorage.setItem("opnexus-rules-view", "cards");
    await ready();
    const alpha = screen.getByText("Alpha").closest("[data-row-id]") as HTMLElement;
    expect(within(alpha).getByTestId("lifecycle-badges")).toBeInTheDocument();
    fireEvent.click(within(alpha).getByRole("button", { name: "ruleLifecycle.rowAction.open" }));
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
  });
});

describe("switching off again", () => {
  it("everything disappears when the server says the feature is off (and the address of its page falls back to the list)", async () => {
    pathname = "/rules/lifecycle";
    governance = { ...ON, rule_lifecycle_enabled: false };
    rules = rules.map((r) => ({ ...r, lifecycle: null }));
    setViewport(1440);
    render(<RulesPage />);
    await screen.findByText("Alpha");
    expect(screen.queryByRole("link", { name: "ruleLifecycle.tab" })).toBeNull();
    expect(screen.queryByTestId("lifecycle-report")).toBeNull();
    expect(screen.queryByTestId("lifecycle-badges")).toBeNull();
    expect(screen.queryByRole("button", { name: /ruleLifecycle\.chip/ })).toBeNull();
    expect(document.body.innerHTML).not.toMatch(/ruleLifecycle/);
  });
});

// Accessibility (axe-core, as scripts/verify_a11y.mjs runs it in a browser; jsdom has no layout, so colour contrast is left to that script).
async function violations(node: Element = document.body): Promise<string[]> {
  const result = await axe.run(node, { rules: { "color-contrast": { enabled: false }, region: { enabled: false } } });
  return result.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(" | ")}`);
}

describe("accessibility", () => {
  it("the list with badges, chips and the tab", async () => {
    await ready();
    expect(await violations()).toEqual([]);
  });
  it("the cards of a phone", async () => {
    await ready(390);
    expect(await violations()).toEqual([]);
  });
  it("the lifecycle dialog of a rule", async () => {
    await ready();
    await menu("Charlie");
    fireEvent.click(await screen.findByRole("menuitem", { name: "ruleLifecycle.rowAction.open" }));
    await screen.findByRole("dialog");
    expect(await violations()).toEqual([]);
  });
  it("the rule editor with the section open", async () => {
    await ready();
    fireEvent.click(within(rowOf("Alpha")).getByRole("button", { name: "rules.edit" }));
    await screen.findByRole("button", { name: /rules\.saveDraft/ });
    fireEvent.click(screen.getByRole("button", { name: /ruleLifecycle\.editor\.title/ }));
    expect(await violations(screen.getByRole("dialog"))).toEqual([]);
  });
  it("the report tab", async () => {
    calls.ruleLifecycleReport = vi.fn(() => Promise.resolve({
      filter: "all", generated_at: "x", total: 1, counts: { all: 1, review_due: 1, review_overdue: 0, expiring: 0, expired: 0, problem: 0, no_owner: 0 },
      items: [{ rule_id: "a", description: "Alpha", interface: "lan", action: "pass", enabled: true, targets: ["fw1"], owner: "net-team", ticket: null, review_on: day(3), reviewed_at: null, reviewed_by: null,
        expires_at: null, auto_disable: false, expiry_state: "none", reason: null, review_state: "due", expiring: false, expired: false, updated_at: null }],
    }));
    pathname = "/rules/lifecycle";
    render(<RulesPage />);
    await screen.findByText("Alpha");
    expect(await violations()).toEqual([]);
  });
});
