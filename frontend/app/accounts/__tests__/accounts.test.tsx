import { configure, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

configure({ asyncUtilTimeout: 2500 });

let held: string[];
const push = vi.fn();
const listFwAccounts = vi.fn();
const createFwAccount = vi.fn();
const dep = (status = "success") => ({ host_id: "h1", host_name: "fw1", status, revert_deadline: null, message: null, password_state: "scrambled", password_set_at: null, password_set_by: null, otp_state: "none", otp_set_at: null, ensure: "present" });
const account = (over: Record<string, unknown> = {}) => ({
  id: "a1", username: "jsmith", full_name: "Jane Smith", email: "", comment: "", disabled: false, expires: null, shell: "", privileges: ["page-system-usermanager", "page-dashboard-all"], admin_group: false,
  memberships_managed: true, ssh_keys_managed: true, ssh_keys: [], group_ids: [], ensure: "present", needs_review: false, adopted_from_host_id: null, created_at: "c", updated_at: "u1",
  target_host_ids: ["h1"], target_group_ids: [], effective_host_ids: ["h1"], workflow_state: "synced",
  workflow_counts: { targets: 1, active_targets: 1, changes: 0, pending: 0, errors: 0, retained: 0 }, deployments: [dep()], ...over,
});
const PRIVS = [
  { id: "page-dashboard-all", name: "Dashboard", authority: "limited" },
  { id: "page-system-usermanager", name: "System: Users", authority: "administrative" },
  { id: "page-all", name: "All pages", authority: "unrestricted" },
];

vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push }), useSearchParams: () => new URLSearchParams(), usePathname: () => "/accounts" }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: !held.some((p) => /\.(write|prepare|operate|manage|deploy)$/.test(p)) }),
    listFwAccounts: (...a: unknown[]) => listFwAccounts(...a),
    createFwAccount: (...a: unknown[]) => createFwAccount(...a),
    listFwGroups: () => Promise.resolve([{ id: "g1", name: "helpdesk", ensure: "present", deployments: [] }]),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw1", status: "online", enabled: true }]),
    listGroups: () => Promise.resolve([]),
    fwPrivileges: () => Promise.resolve({ privileges: PRIVS }),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import { forgetPermissions } from "@/lib/usePermissions";
import { resetApprovalStore } from "@/lib/approval";
import { setViewport } from "@/test/viewport";
import AccountsPage from "../page";

beforeEach(() => {
  forgetPermissions(); resetApprovalStore(); setViewport(1440);
  held = ["hosts.accounts", "accounts.write", "accounts.deploy", "hosts.read"];
  push.mockReset();
  listFwAccounts.mockReset(); listFwAccounts.mockResolvedValue([account()]);
  createFwAccount.mockReset(); createFwAccount.mockResolvedValue(account({ id: "new1" }));
});

describe("the list of firewall accounts", () => {
  it("shows the username as a link, the full name, the state, the rights summary and a chip per firewall", async () => {
    listFwAccounts.mockResolvedValue([account(), account({ id: "a2", username: "bob", full_name: "", workflow_state: "draft", needs_review: true, admin_group: true, disabled: true, deployments: [dep("pending")] })]);
    render(<AccountsPage />);
    const link = await screen.findByRole("link", { name: "jsmith" });
    expect(link).toHaveAttribute("href", "/accounts/a1");
    expect(screen.getByText("Jane Smith")).toBeInTheDocument();
    const table = within(screen.getByRole("table"));
    expect(table.getByText("accounts.state.synced")).toBeInTheDocument();
    expect(table.getByText("accounts.state.draft")).toBeInTheDocument();
    expect(screen.getAllByText("accounts.list.rightsCount").length).toBe(2);
    expect(screen.getByText("accounts.list.adminGroup")).toBeInTheDocument();
    expect(screen.getByText("accounts.list.needsReview")).toBeInTheDocument();
    expect(screen.getByText("accounts.list.disabled")).toBeInTheDocument();
    expect(screen.getAllByText("fw1").length).toBe(2);
    expect(screen.getByText("success")).toBeInTheDocument();
    expect(screen.getByText("pending")).toBeInTheDocument();
  });

  it("filters by name and by state", async () => {
    listFwAccounts.mockResolvedValue([account(), account({ id: "a2", username: "bob", workflow_state: "draft" })]);
    render(<AccountsPage />);
    await screen.findByRole("link", { name: "bob" });
    fireEvent.change(screen.getByRole("searchbox", { name: "accounts.list.search" }), { target: { value: "jsm" } });
    await waitFor(() => expect(screen.queryByRole("link", { name: "bob" })).toBeNull());
    expect(screen.getByRole("link", { name: "jsmith" })).toBeInTheDocument();
  });

  it("shows the empty state in its own words", async () => {
    listFwAccounts.mockResolvedValue([]);
    render(<AccountsPage />);
    expect(await screen.findByText("accounts.none")).toBeInTheDocument();
  });

  it("without hosts.accounts nothing is asked and the reason is shown", async () => {
    held = ["hosts.read"];
    render(<AccountsPage />);
    expect(await screen.findByText("accounts.lock.read")).toBeInTheDocument();
    await new Promise((r) => setTimeout(r, 50));
    expect(listFwAccounts).not.toHaveBeenCalled();
    expect(screen.queryByText("jsmith")).toBeNull();
  });

  it("without accounts.write the create buttons are disabled and carry the lock", async () => {
    held = ["hosts.accounts", "hosts.read"];
    render(<AccountsPage />);
    await screen.findByRole("link", { name: "jsmith" });
    await waitFor(() => expect(screen.getByRole("button", { name: /accounts\.new/ })).toBeDisabled());
    expect(screen.getAllByRole("group", { name: "permissionLock.label" }).length).toBeGreaterThan(0);
  });

  it("has the sub-page navigation with the current page marked", async () => {
    render(<AccountsPage />);
    await screen.findByRole("link", { name: "jsmith" });
    const nav = screen.getByRole("navigation", { name: "accounts.subpages.navLabel" });
    expect(within(nav).getByRole("link", { name: "accounts.subpages.accounts" })).toHaveAttribute("aria-current", "page");
    expect(within(nav).getByRole("link", { name: "accounts.subpages.fleet" })).toHaveAttribute("href", "/accounts/fleet");
    expect(within(nav).getByRole("link", { name: "accounts.subpages.adopt" })).toHaveAttribute("href", "/accounts/adopt");
  });
});

describe("the create form", () => {
  async function open() {
    listFwAccounts.mockResolvedValue([]);
    render(<AccountsPage />);
    fireEvent.click((await screen.findAllByRole("button", { name: /accounts\.new/ }))[0]);
    return await screen.findByPlaceholderText("accounts.form.usernamePlaceholder");
  }

  it("has no field for a password or a second factor", async () => {
    await open();
    expect(document.querySelector('input[type="password"]')).toBeNull();
    expect(screen.queryByLabelText(/password|otp/i)).toBeNull();
  });

  it("sends the draft: name, rights picked from the catalogue of a firewall, groups, public keys, targets", async () => {
    const name = await open();
    fireEvent.change(name, { target: { value: "jsmith" } });
    fireEvent.click(await screen.findByRole("checkbox", { name: /System: Users/ }));
    fireEvent.click(screen.getByRole("checkbox", { name: "accounts.form.adminGroup" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "helpdesk" }));
    fireEvent.change(screen.getByRole("textbox", { name: "accounts.form.sshKeys" }), { target: { value: "ssh-ed25519 AAAAC3 jane@laptop\n\n" } });
    fireEvent.click(screen.getByRole("checkbox", { name: "fw1" }));
    fireEvent.click(screen.getByRole("button", { name: /rules\.saveDraft/ }));
    await waitFor(() => expect(createFwAccount).toHaveBeenCalled());
    expect(createFwAccount.mock.calls[0][0]).toMatchObject({
      username: "jsmith", privileges: ["page-system-usermanager"], admin_group: true, group_ids: ["g1"], ssh_keys: ["ssh-ed25519 AAAAC3 jane@laptop"],
      target_host_ids: ["h1"], target_group_ids: [], expires: null, disabled: false, ensure: "present",
    });
    await waitFor(() => expect(push).toHaveBeenCalledWith("/accounts/new1"));
  });

  it("marks a right with unrestricted access with a warning, and searches the catalogue", async () => {
    await open();
    expect(await screen.findByText("accounts.rights.unrestricted")).toBeInTheDocument();
    fireEvent.change(screen.getByRole("searchbox", { name: "accounts.rights.search" }), { target: { value: "dash" } });
    expect(screen.queryByRole("checkbox", { name: /All pages/ })).toBeNull();
    expect(screen.getByRole("checkbox", { name: /Dashboard/ })).toBeInTheDocument();
  });

  it("refuses a name that is not allowed before anything is sent", async () => {
    const name = await open();
    fireEvent.change(name, { target: { value: "no spaces!" } });
    expect(await screen.findByText("accounts.form.usernameInvalid")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /rules\.saveDraft/ })).toBeDisabled();
  });

  it("shows the server's refusal of a PRIVATE key and empties the box so that it does not stay on the screen", async () => {
    createFwAccount.mockRejectedValueOnce(Object.assign(new Error("x"), { status: 422, code: "ACCOUNTS_SSH_PRIVATE_KEY_REJECTED" }));
    const name = await open();
    fireEvent.change(name, { target: { value: "jsmith" } });
    const box = screen.getByRole("textbox", { name: "accounts.form.sshKeys" }) as HTMLTextAreaElement;
    fireEvent.change(box, { target: { value: "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----" } });
    fireEvent.click(screen.getByRole("button", { name: /rules\.saveDraft/ }));
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    await waitFor(() => expect(box.value).toBe(""));
    expect(push).not.toHaveBeenCalled();
  });

  it("says in text that only public keys are accepted", async () => {
    await open();
    expect(screen.getByText("accounts.form.sshKeysPublicOnly")).toBeInTheDocument();
  });
});
