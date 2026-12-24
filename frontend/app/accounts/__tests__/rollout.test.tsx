import { configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

configure({ asyncUtilTimeout: 2500 });

let held: string[];
let approvalsOn = false;
let checkFor: (ids?: string[]) => Promise<unknown>;
const previewFwAccount = vi.fn();
const deployFwAccount = vi.fn();
const confirmFwAccount = vi.fn();
const removeFwAccountFromHost = vi.fn();
const retryFwAccountRollback = vi.fn();

const TOKEN = "a".repeat(64);
const row = (id: string, name: string, action = "create", over: Record<string, unknown> = {}) => ({ host_id: id, host_name: name, action, status: null, message: null, can_remove: false, can_retry_rollback: false, ...over });
const plan = (hosts: unknown[], over: Record<string, unknown> = {}) => ({ token: TOKEN, hosts, warnings: [], wave: null, can_deploy: true, ...over });
const access = { management_account: "opnexus", management_ok: true, administrators: ["alice"], administrators_before: ["alice", "bob"], lost: [] };
const hostCheck = (id: string, name: string, over: Record<string, unknown> = {}) => ({
  host_id: id, host_name: name, status: "ok", blocks: [], risks: [], warnings: [],
  changes: [{ field: "priv", before: null, after: "page-system-usermanager" }, { field: "authorizedkeys", before: 0, after: 2, kind: "count" }],
  access_after: access, exists_on_host: false, takes_over: false, ...over,
});
const RISK = { code: "accounts_grants_unrestricted", params: { host: "fw-a", name: "jsmith", privs: "page-all" } };
const BLOCK = { code: "accounts_last_admin", params: { host: "fw-b" } };

const account = (over: Record<string, unknown> = {}) => ({ id: "a1", username: "jsmith", updated_at: "u1", deployments: [], ...over });

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: false }),
    previewFwAccount: (...a: unknown[]) => previewFwAccount(...a),
    fwAccountTargetCheck: (_id: string, ids?: string[]) => checkFor(ids),
    deployFwAccount: (...a: unknown[]) => deployFwAccount(...a),
    confirmFwAccount: (...a: unknown[]) => confirmFwAccount(...a),
    removeFwAccountFromHost: (...a: unknown[]) => removeFwAccountFromHost(...a),
    retryFwAccountRollback: (...a: unknown[]) => retryFwAccountRollback(...a),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    approvalSummary: () => Promise.resolve({ enabled: approvalsOn, mode: approvalsOn ? "all" : "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));

import { FwRolloutPanel } from "@/components/accounts/FwRolloutPanel";
import type { FwAccount } from "@/lib/fwAccounts";
import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";

const mount = (obj: Record<string, unknown> = account(), onChanged = vi.fn()) => render(<FwRolloutPanel kind="account" object={obj as unknown as FwAccount} onChanged={onChanged} />);
const deployButton = () => screen.getByRole("button", { name: /accounts\.rollout\.deploy|approvals\.requestButton/ });

beforeEach(() => {
  forgetPermissions(); resetApprovalStore();
  held = ["hosts.accounts", "accounts.write", "accounts.deploy"];
  approvalsOn = false;
  previewFwAccount.mockReset(); deployFwAccount.mockReset(); confirmFwAccount.mockReset(); removeFwAccountFromHost.mockReset(); retryFwAccountRollback.mockReset();
  previewFwAccount.mockResolvedValue(plan([row("h1", "fw-a")]));
  deployFwAccount.mockResolvedValue({});
  confirmFwAccount.mockResolvedValue({});
  removeFwAccountFromHost.mockResolvedValue(undefined);
  retryFwAccountRollback.mockResolvedValue(undefined);
  checkFor = () => Promise.resolve({ hosts: [hostCheck("h1", "fw-a")] });
});

describe("the check of the rollout", () => {
  it("shows the changes table, the key count as a count and the block 'Access after the change'", async () => {
    mount();
    expect(await screen.findByText("accounts.access.title")).toBeInTheDocument();
    expect(screen.getByText("priv")).toBeInTheDocument();           // no catalogue in a test: the field name stands in for its label
    expect(screen.getByText("page-system-usermanager")).toBeInTheDocument();
    expect(screen.getByText("authorizedkeys")).toBeInTheDocument();
    expect(screen.getAllByText("accounts.rollout.keyCount").length).toBeGreaterThanOrEqual(1);     // 0 -> 2 is a count of keys, not a list of keys
    expect(screen.getByText("accounts.access.adminsCount")).toBeInTheDocument();
    expect(screen.getByText("accounts.access.managementOk")).toBeInTheDocument();
    expect(screen.getByText("accounts.rollout.action.create")).toBeInTheDocument();
  });

  it("a block (red, not confirmable) disables the rollout and says so", async () => {
    previewFwAccount.mockResolvedValue(plan([row("h1", "fw-a"), row("h2", "fw-b")]));
    checkFor = () => Promise.resolve({ hosts: [hostCheck("h1", "fw-a"), hostCheck("h2", "fw-b", { status: "blocked", blocks: [BLOCK] })] });
    mount();
    expect(await screen.findByText(/accounts_last_admin/)).toBeInTheDocument();
    expect(deployButton()).toBeDisabled();
    expect(screen.getByText("accounts.rollout.blockedStops")).toBeInTheDocument();
    // a block has no checkbox: nothing to tick that could clear it
    expect(screen.queryByRole("checkbox", { name: /accounts_last_admin/ })).toBeNull();
  });

  it("every risk has its own checkbox; the rollout stays disabled until each is ticked, then sends the checked codes", async () => {
    checkFor = () => Promise.resolve({ hosts: [hostCheck("h1", "fw-a", { risks: [RISK, { code: "accounts_adds_ssh_access", params: { host: "fw-a", name: "jsmith", count: 2 } }] })] });
    mount();
    const first = await screen.findByRole("checkbox", { name: /accounts_grants_unrestricted/ });
    const second = screen.getByRole("checkbox", { name: /accounts_adds_ssh_access/ });
    await waitFor(() => expect(screen.getByText("accounts.rollout.risksFirst")).toBeInTheDocument());
    expect(deployButton()).toBeDisabled();
    fireEvent.click(first);
    expect(deployButton()).toBeDisabled();
    fireEvent.click(second);
    await waitFor(() => expect(deployButton()).toBeEnabled());
    fireEvent.click(deployButton());
    await waitFor(() => expect(deployFwAccount).toHaveBeenCalled());
    expect(deployFwAccount).toHaveBeenCalledWith("a1", { preview_token: TOKEN, host_ids: undefined, acknowledged_risks: ["accounts_grants_unrestricted", "accounts_adds_ssh_access"], comment: undefined });
  });

  it("a firewall that cannot be read is blocked with its own text and cannot be rolled out", async () => {
    checkFor = () => Promise.resolve({ hosts: [hostCheck("h1", "fw-a", { status: "unavailable", blocks: [{ code: "accounts_host_unreadable", params: { host: "fw-a" } }], changes: [], access_after: null })] });
    mount();
    expect(await screen.findByText(/accounts_host_unreadable/)).toBeInTheDocument();
    expect(deployButton()).toBeDisabled();
  });
});

describe("waves", () => {
  beforeEach(() => {
    previewFwAccount.mockImplementation((_id: string, ids?: string[]) => Promise.resolve(plan([row("h1", "fw-a"), row("h2", "fw-b")], { token: ids ? "b".repeat(64) : TOKEN, wave: ids ?? null })));
    checkFor = (ids?: string[]) => Promise.resolve({ hosts: [hostCheck("h1", "fw-a"), hostCheck("h2", "fw-b")].filter((h) => !ids || ids.includes(h.host_id)) });
  });

  it("unticking a firewall makes it 'later', asks for a new check, and the rollout then goes to the wave only with the preview token of that wave", async () => {
    mount();
    const boxes = await screen.findAllByRole("checkbox", { name: "accounts.rollout.includeHost" });
    expect(boxes).toHaveLength(2);
    await waitFor(() => expect(deployButton()).toBeEnabled());
    fireEvent.click(boxes[1]);                                   // fw-b comes later
    expect(await screen.findByText("accounts.rollout.later")).toBeInTheDocument();
    expect(deployButton()).toBeDisabled();                       // the old check was for both firewalls
    expect(screen.getByText("accounts.rollout.checkFirst")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /accounts\.rollout\.check$/ }));
    await waitFor(() => expect(deployButton()).toBeEnabled());
    fireEvent.click(deployButton());
    await waitFor(() => expect(deployFwAccount).toHaveBeenCalled());
    expect(previewFwAccount).toHaveBeenLastCalledWith("a1", ["h1"]);
    expect(deployFwAccount).toHaveBeenCalledWith("a1", expect.objectContaining({ preview_token: "b".repeat(64), host_ids: ["h1"] }));
  });

  it("without a wave no host_ids are sent", async () => {
    mount();
    await waitFor(() => expect(deployButton()).toBeEnabled());
    fireEvent.click(deployButton());
    await waitFor(() => expect(deployFwAccount).toHaveBeenCalled());
    expect(deployFwAccount.mock.calls[0][1].host_ids).toBeUndefined();
  });
});

describe("what is open after a rollout", () => {
  const pending = account({ deployments: [{ host_id: "h1", host_name: "fw-a", status: "pending", message: null, password_state: "set", ensure: "present", revert_deadline: new Date(Date.now() + 90_000).toISOString() }] });
  const pendingNoPassword = account({ deployments: [{ host_id: "h1", host_name: "fw-a", status: "pending", message: null, password_state: "scrambled", ensure: "present", revert_deadline: new Date(Date.now() + 90_000).toISOString() }] });

  it("does not tell a person to sign in with an account nobody has a password for (U1)", async () => {
    previewFwAccount.mockResolvedValue(plan([row("h1", "fw-a", "unchanged", { status: "pending" })], { can_deploy: false }));
    mount(pendingNoPassword);
    expect(await screen.findByText("accounts.rollout.pendingHintAccountNoLogin")).toBeInTheDocument();
    expect(screen.queryByText("accounts.rollout.pendingHintAccount")).not.toBeInTheDocument();
    expect(screen.getByText(/accounts\.rollout\.pendingTitle/)).toBeInTheDocument();
    expect(screen.getByText(/rules\.expiresIn/)).toBeInTheDocument();       // and no dash of its own in front of it
  });

  it("a removal waiting for confirmation does not talk about a password or a sign-in (RV18a, B6)", async () => {
    const removal = account({ ensure: "absent", deployments: [{ host_id: "h1", host_name: "fw-a", status: "pending", message: null, password_state: "scrambled", ensure: "absent", revert_deadline: new Date(Date.now() + 90_000).toISOString() }] });
    previewFwAccount.mockResolvedValue(plan([row("h1", "fw-a", "unchanged", { status: "pending" })], { can_deploy: false }));
    mount(removal);
    expect(await screen.findByText("accounts.rollout.pendingHintAccountRemoval")).toBeInTheDocument();
    expect(screen.queryByText("accounts.rollout.pendingHintAccountNoLogin")).not.toBeInTheDocument();
    expect(screen.queryByText("accounts.rollout.pendingHintAccount")).not.toBeInTheDocument();
  });

  it("shows the window with a countdown and confirms with one button", async () => {
    previewFwAccount.mockResolvedValue(plan([row("h1", "fw-a", "unchanged", { status: "pending" })], { can_deploy: false, warnings: [{ code: "blocked_open", params: {} }] }));
    const onChanged = vi.fn();
    mount(pending, onChanged);
    expect(await screen.findByText("accounts.rollout.pendingTitle")).toBeInTheDocument();
    expect(screen.getByText("accounts.rollout.pendingHintAccount")).toBeInTheDocument();
    expect(screen.getByText("accounts.preview.blocked_open")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /rules\.confirm/ }));
    await waitFor(() => expect(confirmFwAccount).toHaveBeenCalledWith("a1"));
    await waitFor(() => expect(onChanged).toHaveBeenCalled());
  });

  it("does not call the rollout it just made 'an earlier rollout', but still does for one it did not start (RV39)", async () => {
    const waiting = account({ deployments: [{ host_id: "h1", host_name: "fw-a", status: "pending", message: null, password_state: "set", ensure: "present", revert_deadline: new Date(Date.now() + 90_000).toISOString() }] });
    const openWarning = [{ code: "blocked_open", params: {} }];
    const { rerender } = mount();
    await waitFor(() => expect(deployButton()).toBeEnabled());
    fireEvent.click(deployButton());
    await waitFor(() => expect(deployFwAccount).toHaveBeenCalled());
    // the object is read again: the change is open now, and the plan reports it as "open"
    previewFwAccount.mockResolvedValue(plan([row("h1", "fw-a", "unchanged", { status: "pending" })], { can_deploy: false, warnings: openWarning }));
    rerender(<FwRolloutPanel kind="account" object={waiting as unknown as FwAccount} onChanged={vi.fn()} />);
    expect(await screen.findByText("accounts.rollout.pendingTitle")).toBeInTheDocument();
    await waitFor(() => expect(previewFwAccount.mock.calls.length).toBeGreaterThan(2));
    expect(screen.queryByText("accounts.preview.blocked_open")).not.toBeInTheDocument();
  });

  it("names the groups of an account by their names, not by their ids (RV39)", async () => {
    checkFor = () => Promise.resolve({ hosts: [hostCheck("h1", "fw-a", { changes: [{ field: "group_memberships", before: "1999", after: "1999,2000", names: { "1999": "admins", "2000": "operators" } }] })] });
    mount();
    expect(await screen.findByText("admins, operators")).toBeInTheDocument();
    expect(screen.queryByText("1999,2000")).not.toBeInTheDocument();
  });

  it("falls back to the id of a group the firewall did not name (RV39)", async () => {
    checkFor = () => Promise.resolve({ hosts: [hostCheck("h1", "fw-a", { changes: [{ field: "group_memberships", before: null, after: "2000,2001", names: { "2000": "operators" } }] })] });
    mount();
    expect(await screen.findByText("operators, 2001")).toBeInTheDocument();
  });

  it("a former target can be removed (with the token of the preview) or its rollback retried", async () => {
    previewFwAccount.mockResolvedValue(plan([row("h1", "fw-a", "unchanged"), row("h9", "fw-old", "retained", { can_remove: true }), row("h8", "fw-bad", "retained", { can_retry_rollback: true, status: "revert_failed" })]));
    mount();
    fireEvent.click(await screen.findByRole("button", { name: "review.removeFromHost" }));
    await waitFor(() => expect(removeFwAccountFromHost).toHaveBeenCalledWith("a1", "h9", { preview_token: TOKEN, acknowledged_risks: [] }));
    fireEvent.click(screen.getAllByRole("button", { name: "review.retryRollback" })[0]);
    await waitFor(() => expect(retryFwAccountRollback).toHaveBeenCalledWith("a1", "h8"));
  });

  it("when the server wants a risk of the removal confirmed, it is shown and the call is repeated with the codes ticked", async () => {
    previewFwAccount.mockResolvedValue(plan([row("h9", "fw-old", "retained", { can_remove: true })]));
    removeFwAccountFromHost.mockRejectedValueOnce(Object.assign(new Error("x"), { status: 409, code: "ACCOUNTS_RISKS_NOT_ACKNOWLEDGED", params: { risks: ["accounts_deletes_lossy"] } }));
    mount();
    fireEvent.click(await screen.findByRole("button", { name: "review.removeFromHost" }));
    const box = await screen.findByRole("checkbox", { name: /accounts_deletes_lossy/ });
    const go = screen.getByRole("button", { name: "accounts.risks.go" });
    expect(go).toBeDisabled();
    fireEvent.click(box);
    fireEvent.click(go);
    await waitFor(() => expect(removeFwAccountFromHost).toHaveBeenCalledTimes(2));
    expect(removeFwAccountFromHost).toHaveBeenLastCalledWith("a1", "h9", { preview_token: TOKEN, acknowledged_risks: ["accounts_deletes_lossy"] });
  });
});

describe("permissions and approvals", () => {
  it("without accounts.deploy the rollout button is disabled and carries the lock", async () => {
    held = ["hosts.accounts", "accounts.write"];
    mount();
    await screen.findByText("accounts.access.title");
    await waitFor(() => expect(deployButton()).toBeDisabled());
    expect(screen.getAllByRole("group", { name: "permissionLock.label" }).length).toBeGreaterThan(0);
  });

  it("with the four-eyes duty on the button asks for an approval", async () => {
    approvalsOn = true;
    held = [...held, "approvals.read"];
    mount();
    expect(await screen.findByRole("button", { name: "approvals.requestButton" })).toBeInTheDocument();
  });

  it("an error of the server is shown and the panel reads the plan again", async () => {
    deployFwAccount.mockRejectedValueOnce(Object.assign(new Error("x"), { status: 409, code: "ACCOUNTS_BLOCKED", params: { host: "fw-a" } }));
    mount();
    await waitFor(() => expect(deployButton()).toBeEnabled());
    fireEvent.click(deployButton());
    expect(await screen.findByRole("alert")).toHaveTextContent("common.requestFailed");
    await waitFor(() => expect(previewFwAccount.mock.calls.length).toBeGreaterThan(2));
  });
});


describe("a change made by hand on a rolled-out account (U1)", () => {
  const settled = (drift: string[]) => account({ deployments: [{ host_id: "h1", host_name: "fw-a", status: "success", message: null, revert_deadline: null, drift_fields: drift }] });

  it("reads the targets that need nothing as well, shows what changed by hand and lets the check run", async () => {
    previewFwAccount.mockResolvedValue(plan([row("h1", "fw-a", "unchanged", { status: "success" })], { can_deploy: false }));
    const asked: unknown[] = [];
    checkFor = (ids) => { asked.push(ids); return Promise.resolve({ hosts: [hostCheck("h1", "fw-a", { drift: ["comment"], changes: [{ field: "comment", before: "hand change", after: "" }] })] }); };
    const onChanged = vi.fn();
    mount(settled([]), onChanged);
    await waitFor(() => expect(screen.getByText(/accounts\.rollout\.drift/)).toBeInTheDocument());
    expect(screen.getByRole("button", { name: /accounts\.rollout\.check/ })).toBeEnabled();           // nothing is ticked, the check is still usable
    await waitFor(() => expect(onChanged).toHaveBeenCalled());                                         // the list knew nothing of it: the object is read again
    expect(asked.length).toBeGreaterThan(0);
  });

  it("does not read the object again when the list already knows the deviation", async () => {
    previewFwAccount.mockResolvedValue(plan([row("h1", "fw-a", "update", { status: "success", drift: ["comment"] })]));
    checkFor = () => Promise.resolve({ hosts: [hostCheck("h1", "fw-a", { drift: ["comment"], changes: [{ field: "comment", before: "hand change", after: "" }] })] });
    const onChanged = vi.fn();
    mount(settled(["comment"]), onChanged);
    await waitFor(() => expect(deployButton()).toBeEnabled());
    expect(screen.getByText(/accounts\.rollout\.drift/)).toBeInTheDocument();
    expect(onChanged).not.toHaveBeenCalled();
  });

  it("shows only the changes that say something, in the order of the form, and disabled as a word", async () => {
    previewFwAccount.mockResolvedValue(plan([row("h1", "fw-a", "create")]));
    checkFor = () => Promise.resolve({ hosts: [hostCheck("h1", "fw-a", { changes: [
      { field: "authorizedkeys", before: 0, after: 0, kind: "count" }, { field: "name", before: null, after: "jsmith" }, { field: "comment", before: null, after: "" },
      { field: "disabled", before: "1", after: "0" }, { field: "descr", before: null, after: "John" }] })] });
    mount();
    await waitFor(() => expect(deployButton()).toBeEnabled());
    const rows = screen.getAllByRole("row").slice(1).map((r) => r.textContent ?? "");
    expect(rows).toHaveLength(3);
    expect(rows[0]).toContain("jsmith");
    expect(rows[1]).toContain("John");
    expect(rows[2]).toContain("accounts.rollout.yes");
    expect(rows[2]).toContain("accounts.rollout.no");
  });
});
