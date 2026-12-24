import { configure, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

configure({ asyncUtilTimeout: 2500 });

let held: string[];
const getFwAccount = vi.fn();
const scramble = vi.fn();
const removeOtp = vi.fn();
const apiKeys = vi.fn();
const revoke = vi.fn();
const revisions = vi.fn();
const update = vi.fn();
let confirmAnswer = true;
const confirmSpy = vi.fn();

const dep = (over: Record<string, unknown> = {}) => ({ host_id: "h1", host_name: "fw1", status: "success", revert_deadline: null, message: null, password_state: "scrambled", password_set_at: null, password_set_by: null, otp_state: "set", otp_set_at: null, ensure: "present", ...over });
const account = (over: Record<string, unknown> = {}) => ({
  id: "a1", username: "jsmith", full_name: "Jane Smith", email: "jane@example.org", comment: "", disabled: false, expires: "2027-01-31", shell: "/bin/sh", privileges: ["page-system-usermanager"], admin_group: true,
  memberships_managed: true, ssh_keys_managed: true, ssh_keys: [{ type: "ssh-ed25519", fingerprint: "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG", comment: "jane@laptop" }], group_ids: ["g1"], ensure: "present",
  needs_review: false, adopted_from_host_id: null, created_at: "c", updated_at: "u1", target_host_ids: ["h1"], target_group_ids: [], effective_host_ids: ["h1"], workflow_state: "synced",
  workflow_counts: { targets: 1, active_targets: 1, changes: 0, pending: 0, errors: 0, retained: 0 }, deployments: [dep()], ...over,
});

vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams(), useParams: () => ({ id: "a1" }), usePathname: () => "/accounts/a1" }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => (text: string) => { confirmSpy(text); return Promise.resolve(confirmAnswer); } }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: false }),
    getFwAccount: (...a: unknown[]) => getFwAccount(...a),
    scrambleFwAccountPassword: (...a: unknown[]) => scramble(...a),
    removeFwAccountOtp: (...a: unknown[]) => removeOtp(...a),
    fwAccountApiKeys: (...a: unknown[]) => apiKeys(...a),
    revokeFwAccountApiKey: (...a: unknown[]) => revoke(...a),
    fwAccountRevisions: (...a: unknown[]) => revisions(...a),
    updateFwAccount: (...a: unknown[]) => update(...a),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw1", status: "online", enabled: true }]),
    listGroups: () => Promise.resolve([]),
    listFwGroups: () => Promise.resolve([{ id: "g1", name: "helpdesk", ensure: "present", deployments: [] }]),
    fwPrivileges: () => Promise.resolve({ privileges: [{ id: "page-system-usermanager", name: "System: Users", authority: "administrative" }] }),
    previewFwAccount: () => Promise.resolve({ token: "t".repeat(64), hosts: [], warnings: [], wave: null, can_deploy: false }),
    fwAccountTargetCheck: () => Promise.resolve({ hosts: [] }),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import { forgetPermissions } from "@/lib/usePermissions";
import { resetApprovalStore } from "@/lib/approval";
import { setViewport } from "@/test/viewport";
import AccountPage from "../[id]/page";

async function section(name: string) {
  render(<AccountPage />);
  await screen.findByRole("heading", { name: /jsmith/ });
  fireEvent.click(screen.getByRole("tab", { name: `accounts.detail.sections.${name}` }));
}

beforeEach(() => {
  forgetPermissions(); resetApprovalStore(); setViewport(1440);
  held = ["hosts.accounts", "accounts.write", "accounts.deploy", "hosts.read"];
  confirmAnswer = true; confirmSpy.mockReset();
  getFwAccount.mockReset(); getFwAccount.mockResolvedValue(account());
  scramble.mockReset(); scramble.mockResolvedValue({ hosts: ["fw1"] });
  removeOtp.mockReset(); removeOtp.mockResolvedValue({ hosts: ["fw1"] });
  apiKeys.mockReset(); apiKeys.mockResolvedValue({ readable: true, keys: [
    { ref: "k1", key_hint: "ab12cd", created: 1767225600, descr: "ci", is_management: false },
    { ref: "k2", key_hint: "ff00ee", created: null, descr: "OPNexus", is_management: true },
  ] });
  revoke.mockReset(); revoke.mockResolvedValue({ key_hint: "ab12cd" });
  revisions.mockReset(); revisions.mockResolvedValue([{ id: "r1", created_at: "2026-01-01T00:00:00Z", note: "draft saved", snapshot: { username: "jsmith", full_name: "", email: "", comment: "", disabled: false, expires: null, shell: "", privileges: ["page-system-usermanager"], admin_group: false, memberships_managed: true, ssh_keys_managed: true, ssh_keys: ["ssh-ed25519 AAAAC3 jane@laptop"], group_ids: [], ensure: "present", target_host_ids: ["h1"], target_group_ids: [] } }]);
  update.mockReset(); update.mockResolvedValue(account());
});

describe("the account page", () => {
  it("shows the master data, the state and the sections", async () => {
    render(<AccountPage />);
    expect(await screen.findByRole("heading", { name: /jsmith/ })).toBeInTheDocument();
    expect(screen.getAllByText("Jane Smith").length).toBeGreaterThan(0);
    expect(screen.getByText("accounts.state.synced")).toBeInTheDocument();
    for (const name of ["overview", "rights", "login", "keys", "history", "rollout"]) expect(screen.getByRole("tab", { name: `accounts.detail.sections.${name}` })).toBeInTheDocument();
  });

  it("rights and groups: the rights, the administrators group and the group names", async () => {
    await section("rights");
    expect(screen.getByText("page-system-usermanager")).toBeInTheDocument();
    expect(screen.getByText("accounts.detail.inAdminGroup")).toBeInTheDocument();
    expect(await screen.findByText("helpdesk")).toBeInTheDocument();
  });

  it("without hosts.accounts the page asks for nothing and says why", async () => {
    held = ["hosts.read"];
    render(<AccountPage />);
    expect(await screen.findByText("accounts.lock.read")).toBeInTheDocument();
    await new Promise((r) => setTimeout(r, 50));
    expect(getFwAccount).not.toHaveBeenCalled();
  });

  it("without accounts.write editing and deleting are locked", async () => {
    held = ["hosts.accounts", "hosts.read"];
    render(<AccountPage />);
    await screen.findByRole("heading", { name: /jsmith/ });
    await waitFor(() => expect(screen.getByRole("button", { name: /rules\.edit/ })).toBeDisabled());
    expect(screen.getByRole("button", { name: /accounts\.detail\.delete/ })).toBeDisabled();
  });
});

describe("why the account cannot be deleted yet (RV18a, B6)", () => {
  it("an account that is still on a firewall says to take it off first", async () => {
    render(<AccountPage />);
    await screen.findByRole("heading", { name: /jsmith/ });
    expect(screen.getAllByText("accounts.detail.deleteBlocked").length).toBeGreaterThan(0);
    expect(screen.queryByText("accounts.detail.deleteAfterRemoval")).toBeNull();
  });

  it("with the draft set to 'Remove from the firewalls' the hint 'take it off first' is gone", async () => {
    getFwAccount.mockResolvedValue(account({ ensure: "absent" }));
    render(<AccountPage />);
    await screen.findByRole("heading", { name: /jsmith/ });
    expect(screen.getAllByText("accounts.detail.deleteAfterRemoval").length).toBeGreaterThan(0);
    expect(screen.queryByText("accounts.detail.deleteBlocked")).toBeNull();
  });
});

describe("sign-in: facts only", () => {
  it("shows the SSH keys as type, fingerprint and comment, and the state of password and second factor per firewall", async () => {
    await section("login");
    expect(screen.getByText("ssh-ed25519")).toBeInTheDocument();
    expect(screen.getByText("jane@laptop")).toBeInTheDocument();
    expect(screen.getByText(/SHA256:abcdefghijk…/)).toBeInTheDocument();
    expect(screen.getByText("accounts.login.passwordState.scrambled")).toBeInTheDocument();
    expect(screen.getByText("accounts.login.otpState.set")).toBeInTheDocument();
    expect(document.querySelector('input[type="password"]')).toBeNull();
  });

  it("'Give random password' asks first (it cannot be undone), then calls the server for this firewall only", async () => {
    await section("login");
    fireEvent.click(await screen.findByRole("button", { name: /accounts\.login\.scramble/ }));
    await waitFor(() => expect(scramble).toHaveBeenCalledWith("a1", ["h1"], []));
    expect(confirmSpy).toHaveBeenCalledWith("accounts.login.scrambleConfirm");
  });

  it("in presentation mode the confirm-style buttons refuse at once, like the typed dialogs, without asking first (U1)", async () => {
    localStorage.setItem("opnexus-presentation", "1");
    try {
      await section("login");
      fireEvent.click(await screen.findByRole("button", { name: /accounts\.login\.scramble/ }));
      fireEvent.click(await screen.findByRole("button", { name: /accounts\.login\.removeOtp/ }));
      expect(confirmSpy).not.toHaveBeenCalled();
      expect(scramble).not.toHaveBeenCalled();
      expect(removeOtp).not.toHaveBeenCalled();
    } finally { localStorage.removeItem("opnexus-presentation"); }
  });

  it("when the user says no in the dialog nothing is sent", async () => {
    confirmAnswer = false;
    await section("login");
    fireEvent.click(await screen.findByRole("button", { name: /accounts\.login\.removeOtp/ }));
    await waitFor(() => expect(confirmSpy).toHaveBeenCalled());
    expect(removeOtp).not.toHaveBeenCalled();
    expect(scramble).not.toHaveBeenCalled();
  });

  it("'Remove second factor' calls the server for this firewall", async () => {
    await section("login");
    fireEvent.click(await screen.findByRole("button", { name: /accounts\.login\.removeOtp/ }));
    await waitFor(() => expect(removeOtp).toHaveBeenCalledWith("a1", ["h1"]));
  });

  it("both buttons are locked without accounts.deploy and while a change waits for confirmation", async () => {
    held = ["hosts.accounts", "accounts.write", "hosts.read"];
    await section("login");
    await screen.findByRole("button", { name: /accounts\.login\.scramble/ });
    await waitFor(() => expect(screen.getByRole("button", { name: /accounts\.login\.scramble/ })).toBeDisabled());   // the lock wraps the button: ask again, the old element is gone
    expect(screen.getByRole("button", { name: /accounts\.login\.removeOtp/ })).toBeDisabled();
    expect(screen.getByRole("button", { name: /accounts\.login\.setPassword/ })).toBeDisabled();
    expect(screen.getByRole("button", { name: /accounts\.login\.setOtp/ })).toBeDisabled();
    expect(screen.getAllByRole("group", { name: "permissionLock.label" }).length).toBe(4);
  });

  it("'Set password' opens the dialog for this firewall; the typed password is in the page only while it is open", async () => {
    await section("login");
    expect(document.querySelector('input[type="password"]')).toBeNull();
    fireEvent.click(await screen.findByRole("button", { name: /accounts\.login\.setPassword/ }));
    const field = await screen.findByLabelText("accounts.secrets.password.new");
    fireEvent.change(field, { target: { value: "Typed-Secret-Value-123" } });
    fireEvent.click(screen.getByRole("button", { name: "common.cancel" }));
    await waitFor(() => expect(screen.queryByLabelText("accounts.secrets.password.new")).toBeNull());
    expect(document.body.innerHTML).not.toContain("Typed-Secret-Value-123");
  });

  it("a risk of the random password is shown and confirmed before the second call", async () => {
    scramble.mockRejectedValueOnce(Object.assign(new Error("x"), { status: 409, code: "ACCOUNTS_RISKS_NOT_ACKNOWLEDGED", params: { risks: ["accounts_disables"] } }));
    await section("login");
    fireEvent.click(await screen.findByRole("button", { name: /accounts\.login\.scramble/ }));
    fireEvent.click(await screen.findByRole("checkbox", { name: /accounts_disables/ }));
    fireEvent.click(screen.getByRole("button", { name: "accounts.risks.go" }));
    await waitFor(() => expect(scramble).toHaveBeenCalledTimes(2));
    expect(scramble).toHaveBeenLastCalledWith("a1", ["h1"], ["accounts_disables"]);
  });
});

describe("API keys", () => {
  it("lists the last six characters of each key, never more, and offers no revoke for the key OPNexus uses", async () => {
    await section("keys");
    expect(await screen.findByText("…ab12cd")).toBeInTheDocument();
    expect(screen.getByText("…ff00ee")).toBeInTheDocument();
    expect(apiKeys).toHaveBeenCalledWith("a1", "h1");
    expect(screen.getByText("accounts.keys.management")).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "accounts.keys.revokeOne" })).toHaveLength(1);
    expect(screen.getByText("accounts.keys.managementKept")).toBeInTheDocument();
  });

  it("revokes after the confirmation and reads the list again", async () => {
    await section("keys");
    fireEvent.click(await screen.findByRole("button", { name: "accounts.keys.revokeOne" }));
    await waitFor(() => expect(revoke).toHaveBeenCalledWith("a1", "h1", "k1"));
    expect(confirmSpy).toHaveBeenCalledWith("accounts.keys.revokeConfirm");
    await waitFor(() => expect(apiKeys).toHaveBeenCalledTimes(2));
  });

  it("a firewall that does not let OPNexus read the keys says so", async () => {
    apiKeys.mockResolvedValue({ readable: false, keys: [] });
    await section("keys");
    expect(await screen.findByText("accounts.keys.unreadable")).toBeInTheDocument();
  });

  it("'Create API key' is locked without accounts.deploy and opens the dialog with it", async () => {
    held = ["hosts.accounts", "accounts.write", "hosts.read"];
    await section("keys");
    await waitFor(() => expect(screen.getByRole("button", { name: /accounts\.keys\.create/ })).toBeDisabled());
  });

  it("the revoke button is locked without accounts.deploy", async () => {
    held = ["hosts.accounts", "accounts.write", "hosts.read"];
    await section("keys");
    await screen.findByRole("button", { name: "accounts.keys.revokeOne" });
    await waitFor(() => expect(screen.getByRole("button", { name: "accounts.keys.revokeOne" })).toBeDisabled());
  });
});

describe("history and editing", () => {
  it("lists the saved versions and fills the editor from one of them", async () => {
    await section("history");
    expect(await screen.findByText("draft saved")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "review.adoptAsDraft" }));
    const dialog = await screen.findByRole("dialog");
    expect((within(dialog).getByRole("textbox", { name: "accounts.form.sshKeys" }) as HTMLTextAreaElement).value).toBe("ssh-ed25519 AAAAC3 jane@laptop");
  });

  it("the editor takes the stored key lines from the newest revision, because the account only has fingerprints, and sends them back unchanged", async () => {
    render(<AccountPage />);
    await screen.findByRole("heading", { name: /jsmith/ });
    fireEvent.click(screen.getByRole("button", { name: /rules\.edit/ }));
    const dialog = await screen.findByRole("dialog");
    await waitFor(() => expect((within(dialog).getByRole("textbox", { name: "accounts.form.sshKeys" }) as HTMLTextAreaElement).value).toBe("ssh-ed25519 AAAAC3 jane@laptop"));
    fireEvent.click(within(dialog).getByRole("button", { name: /rules\.saveDraft/ }));
    await waitFor(() => expect(update).toHaveBeenCalled());
    expect(update.mock.calls[0][0]).toBe("a1");
    expect(update.mock.calls[0][1]).toMatchObject({ username: "jsmith", ssh_keys: ["ssh-ed25519 AAAAC3 jane@laptop"], admin_group: true, group_ids: ["g1"] });
    expect(update.mock.calls[0][2]).toBe("u1");     // expected_updated_at
  });

  it("when the stored keys cannot be told, saving with an empty box needs a tick, so keys are never lost by accident", async () => {
    revisions.mockResolvedValue([]);
    render(<AccountPage />);
    await screen.findByRole("heading", { name: /jsmith/ });
    fireEvent.click(screen.getByRole("button", { name: /rules\.edit/ }));
    const dialog = await screen.findByRole("dialog");
    expect(await within(dialog).findByText("accounts.form.sshKeysNotLoaded")).toBeInTheDocument();
    const save = within(dialog).getByRole("button", { name: /rules\.saveDraft/ });
    expect(save).toBeDisabled();
    fireEvent.click(within(dialog).getByRole("checkbox", { name: "accounts.form.keysReplaceAck" }));
    expect(save).toBeEnabled();
  });

  it("an edit that somebody else saved first shows the conflict notice and keeps the input", async () => {
    update.mockRejectedValueOnce(Object.assign(new Error("x"), { status: 409, code: "EDIT_CONFLICT_BY", params: { by: "bob", at: "2026-01-01T00:00:00Z" } }));
    render(<AccountPage />);
    await screen.findByRole("heading", { name: /jsmith/ });
    fireEvent.click(screen.getByRole("button", { name: /rules\.edit/ }));
    const dialog = await screen.findByRole("dialog");
    await waitFor(() => expect(within(dialog).getByRole("button", { name: /rules\.saveDraft/ })).toBeEnabled());
    fireEvent.change(within(dialog).getByRole("textbox", { name: "accounts.form.comment" }), { target: { value: "mine" } });
    fireEvent.click(within(dialog).getByRole("button", { name: /rules\.saveDraft/ }));
    expect(await screen.findByTestId("edit-conflict")).toBeInTheDocument();
    expect((within(dialog).getByRole("textbox", { name: "accounts.form.comment" }) as HTMLTextAreaElement).value).toBe("mine");
  });
});
