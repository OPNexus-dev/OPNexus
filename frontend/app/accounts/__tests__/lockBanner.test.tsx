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
    listFwGroups: () => Promise.resolve([{ id: "g1", name: "helpdesk", description: "", privileges: [], source_networks: [], ensure: "present", needs_review: false, adopted_from_host_id: null, created_at: "c", updated_at: "u", target_host_ids: [], target_group_ids: [], effective_host_ids: [], member_count: 0, workflow_state: "draft", workflow_counts: { targets: 0, active_targets: 0, changes: 0, pending: 0, errors: 0, retained: 0 }, deployments: [] }]),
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
import AccountsPage from "../page";
import GroupsPage from "../groups/page";
import AdoptPage from "../adopt/page";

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


describe("page banner and reasons on the accounts pages (R1-10, R1-7 of the live test)", () => {
  const readerOnly = () => { held = ["hosts.accounts", "hosts.read"]; };

  it("the detail page says once at the top that changing is locked", async () => {
    readerOnly();
    render(<AccountPage />);
    await screen.findByRole("heading", { name: /jsmith/ });
    const note = await screen.findByRole("note");
    expect(note).toBeInTheDocument();
    expect(screen.getByText("permissionLock.notice.title")).toBeInTheDocument();
  });

  it("the list, the groups and the adopt page carry the same banner for a reader", async () => {
    readerOnly();
    for (const Page of [AccountsPage, GroupsPage, AdoptPage]) {
      const { unmount } = render(<Page />);
      expect(await screen.findByRole("note")).toBeInTheDocument();
      unmount();
    }
  });

  it("an account that may write sees no banner", async () => {
    render(<AccountsPage />);
    await screen.findByRole("link", { name: "jsmith" }).catch(() => null);
    expect(screen.queryByRole("note")).toBeNull();
  });

  it("without the right to see accounts there is only the read lock text, no second banner", async () => {
    held = ["hosts.read"];
    render(<AccountsPage />);
    expect(await screen.findByText("accounts.lock.read")).toBeInTheDocument();
    expect(screen.queryByRole("note")).toBeNull();
  });

  it("Delete draft greyed out because the account is still on a firewall: the reason is visible text, not only a tooltip", async () => {
    render(<AccountPage />);
    await screen.findByRole("heading", { name: /jsmith/ });
    expect(screen.getByRole("button", { name: /accounts\.detail\.delete/ })).toBeDisabled();
    expect(screen.getByText("accounts.detail.deleteBlocked")).toBeInTheDocument();
  });

  it("Edit greyed out while a roll-out runs says why", async () => {
    getFwAccount.mockResolvedValue(account({ deployments: [dep({ status: "pending" })] }));
    render(<AccountPage />);
    await screen.findByRole("heading", { name: /jsmith/ });
    expect(screen.getByText("accounts.detail.busyNote")).toBeInTheDocument();
  });

  it("an account without deployments has neither reason line", async () => {
    getFwAccount.mockResolvedValue(account({ deployments: [] }));
    render(<AccountPage />);
    await screen.findByRole("heading", { name: /jsmith/ });
    expect(screen.queryByText("accounts.detail.deleteBlocked")).toBeNull();
    expect(screen.queryByText("accounts.detail.busyNote")).toBeNull();
  });
});
