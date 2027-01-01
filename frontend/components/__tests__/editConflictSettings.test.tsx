import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import type { ReactElement } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// R23 (1.43): every settings form sends the version it was filled from, shows "changed in the meantime" when somebody saved first,
// keeps what was typed until "Reload", and fetches the current values on "Reload".
const m = vi.hoisted(() => ({
  getGuiAccess: vi.fn(), updateGuiAccess: vi.fn(),
  getBackupSettings: vi.fn(), updateBackupSettings: vi.fn(),
  getGitExport: vi.fn(), updateGitExport: vi.fn(),
  getAuditExport: vi.fn(), updateAuditExport: vi.fn(),
  getOidcSettings: vi.fn(), updateOidcSettings: vi.fn(),
  getGovernance: vi.fn(), updateGovernance: vi.fn(), setRequireDeployComment: vi.fn(), updateCleanupSettings: vi.fn(),
  systemSettings: vi.fn(), saveSystemSettings: vi.fn(),
  updateCheck: vi.fn(), updateUpdateCheck: vi.fn(), updaterStatus: vi.fn(),
  listRoles: vi.fn(), listPermissions: vi.fn(), updateRole: vi.fn(), createRole: vi.fn(), deleteRole: vi.fn(),
}));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
// Like the real provider, the functions keep their identity between renders (effects depend on `errorMessage`).
const lang = vi.hoisted(() => {
  const value = {
    t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
    locale: "en-GB",
    language: "en",
    errorMessage: (e: unknown) => `err:${(e as { code?: string }).code ?? (e as Error).message}`,
  };
  return value;
});
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => true, useHolds: () => true, usePermissions: () => ({ loaded: true, permissions: new Set<string>(["roles.manage", "hosts.read"]), readOnly: false }) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));

import { ApiError } from "@/lib/api";
import { AuditExportSection } from "@/components/AuditExportSection";
import { BackupSettingsSection } from "@/components/BackupSettingsSection";
import { CleanupSettings } from "@/components/CleanupSettings";
import { GitExportSection } from "@/components/GitExportSection";
import { GuiAccessSection } from "@/components/GuiAccessSection";
import { OidcSection } from "@/components/OidcSection";
import { GovernanceSwitches } from "@/components/GovernanceSwitches";
import { OpnexusUpdateSection } from "@/components/OpnexusUpdateSection";
import { RolesSection } from "@/components/RolesSection";
import { SystemSettingsSection } from "@/components/SystemSettingsSection";

const conflict = () => new ApiError(409, "changed", "EDIT_CONFLICT_BY", { by: "alice", at: "2026-12-04T10:30:00Z" });
const generic = () => new ApiError(409, "changed", "EINTRAG_WURDE_INZWISCHEN_GEAENDERT_NEU_LADEN_UND_AENDERUNGEN_B5A5CE87");
type Mock = ReturnType<typeof vi.fn>;

interface Scenario {
  ui: ReactElement;
  field: () => HTMLElement;          // the input that gets edited
  typed: string;                     // what the user types
  fresh: string;                     // what the field shows after "Reload" (from the second answer of the server)
  get: Mock; update: Mock;
  first: unknown; second: unknown;   // the two answers of the server (versions v1 and v2)
  ok: unknown;                       // what a successful save answers
  version: (call: unknown[]) => unknown;   // where the version sits in a call of `update`
  save?: () => void;
}

async function runScenario(s: Scenario) {
  s.get.mockReset(); s.update.mockReset();
  s.get.mockResolvedValue(s.first);
  render(s.ui);
  await waitFor(() => expect(s.field()).toBeInTheDocument());
  // the field exists before the server's first answer is applied: typing before that answer would be overwritten by it
  // (the form is then not dirty and Save stays disabled - a rare race that made "Backups" fail now and then)
  await waitFor(() => expect(s.get).toHaveBeenCalled());
  await act(async () => { await Promise.resolve(); });
  await waitFor(() => expect(s.field()).toBeEnabled());   // forms that disable their fields until the answer is applied
  const save = s.save ?? (() => fireEvent.click(screen.getByRole("button", { name: "common.save" })));

  // 1. a save carries the version the form was filled from; a refusal shows the notice and keeps the input
  fireEvent.change(s.field(), { target: { value: s.typed } });
  s.update.mockRejectedValueOnce(conflict());
  save();
  await waitFor(() => expect(s.update).toHaveBeenCalledTimes(1));
  expect(s.version(s.update.mock.calls[0])).toBe("v1");
  const notice = await screen.findByTestId("edit-conflict");
  expect(notice).toHaveTextContent("alice");
  expect(notice).toHaveTextContent("editConflict.reload");
  expect((s.field() as HTMLInputElement).value).toBe(s.typed);           // nothing typed is lost
  expect(screen.queryByText(/err:EDIT_CONFLICT_BY/)).toBeNull();          // and no second, generic error next to it

  // 2. "Reload" fetches the current values, drops the notice, and the next save uses the new version
  s.get.mockResolvedValue(s.second);
  fireEvent.click(within(notice).getByRole("button", { name: "editConflict.reload" }));
  await waitFor(() => expect(screen.queryByTestId("edit-conflict")).toBeNull());
  expect((s.field() as HTMLInputElement).value).toBe(s.fresh);
  fireEvent.change(s.field(), { target: { value: s.typed } });
  s.update.mockResolvedValueOnce(s.ok);
  save();
  await waitFor(() => expect(s.update).toHaveBeenCalledTimes(2));
  expect(s.version(s.update.mock.calls[1])).toBe("v2");
}

const gui = (version: string, idle: number) => ({
  enabled: false, idle_timeout_minutes: idle, absolute_timeout_minutes: 60, slot_count: 4, available: true, unavailable_reasons: [], slots: [], updated_by: null, updated_at: null, version,
});
const backup = (version: string, keep: number) => ({
  scheduled_enabled: true, interval_hours: 24, keep_count: keep, offsite_enabled: false, last_run_at: null, last_offsite_ok_at: null, last_offsite_error: null,
  s3_endpoint: null, s3_region: "us-east-1", s3_bucket: null, s3_prefix: "opnexus", s3_access_key: null, s3_path_style: true, s3_secret_set: false, passphrase_set: false, version,
});
const gitExport = (version: string, remote: string) => ({
  enabled: true, remote_url: remote, remote_branch: "main", auth_kind: "none", auth_user: null, token_set: false, ssh_key_set: false, last_run_at: null, last_ok_at: null,
  last_commits: 0, last_error: null, push_pending: false, last_push_at: null, last_push_error: null, git_available: true, hosts: [], version,
});
const auditExport = (version: string, host: string) => ({
  syslog_enabled: true, syslog_host: host, syslog_port: 514, syslog_protocol: "udp", webhook_enabled: false, webhook_url: null, webhook_signing_secret_set: false,
  last_success_at: null, last_error: null, last_error_at: null, version,
});
const oidc = (version: string, name: string) => ({
  enabled: true, display_name: name, issuer: "https://idp.example", client_id: "opnexus", client_secret_set: true, scopes: "openid", groups_claim: "groups",
  admin_group: null, operator_group: null, read_only_group: null, role_mappings: [], version,
});
const governance = (version: string, sources: string[] = ["172.16.0.0/12"]) => ({
  operators_may_deploy: true, require_deploy_comment: false, cleanup_max_rules: 10, cleanup_delete_min_days: 7,
  cleanup_management_sources: sources, cleanup_management_sources_configured: true, cleanup_management_ports: [], cleanup_management_ports_configured: false, version,
});
const sys = (version: string, value: number) => ({
  version,
  settings: [{ key: "poll_x", group: "operation", kind: "int", unit: "", min: 1, max: 100, value, default: 5, source: "ui", env: null }],
});

const syncGrace = (version: string, value: number) => ({
  version,
  settings: [{ key: "network_sync_grace_hours", group: "notifications", kind: "int", unit: "hours", min: 1, max: 168, value, default: 24, source: "ui", env: null }],
});

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  m.listRoles.mockResolvedValue([]);
  m.listPermissions.mockResolvedValue([]);
});

describe("Settings forms send their version and report a conflict (R23)", () => {
  it("GUI access", () => runScenario({
    ui: <GuiAccessSection />, field: () => screen.getAllByRole("spinbutton")[0], typed: "20", fresh: "45",
    get: m.getGuiAccess, update: m.updateGuiAccess, first: gui("v1", 15), second: gui("v2", 45), ok: gui("v3", 20),
    version: (c) => (c[0] as { expected_version?: string }).expected_version,
  }));

  it("Backups", () => runScenario({
    ui: <BackupSettingsSection />, field: () => screen.getAllByRole("spinbutton")[0], typed: "50", fresh: "12",
    get: m.getBackupSettings, update: m.updateBackupSettings, first: backup("v1", 30), second: backup("v2", 12), ok: backup("v3", 50),
    version: (c) => (c[0] as { expected_version?: string }).expected_version,
  }));

  it("Git export", () => runScenario({
    ui: <GitExportSection />, field: () => screen.getAllByRole("textbox")[0], typed: "https://git.example.test/new.git", fresh: "https://git.example.test/other.git",
    get: m.getGitExport, update: m.updateGitExport, first: gitExport("v1", "https://git.example.test/a.git"), second: gitExport("v2", "https://git.example.test/other.git"),
    ok: gitExport("v3", "https://git.example.test/new.git"),
    version: (c) => (c[0] as { expected_version?: string }).expected_version,
  }));

  it("Audit export", () => runScenario({
    ui: <AuditExportSection />, field: () => screen.getAllByRole("textbox")[0], typed: "other.lan", fresh: "newer.lan",
    get: m.getAuditExport, update: m.updateAuditExport, first: auditExport("v1", "syslog.lan"), second: auditExport("v2", "newer.lan"), ok: auditExport("v3", "other.lan"),
    version: (c) => (c[0] as { expected_version?: string }).expected_version,
  }));

  it("SSO", () => {
    m.getGovernance.mockResolvedValue(governance("g1"));
    return runScenario({
      ui: <OidcSection />, field: () => screen.getAllByRole("textbox")[0], typed: "Company login", fresh: "Corporate SSO",
      get: m.getOidcSettings, update: m.updateOidcSettings, first: oidc("v1", "SSO"), second: oidc("v2", "Corporate SSO"), ok: oidc("v3", "Company login"),
      version: (c) => (c[0] as { expected_version?: string }).expected_version,
      save: () => fireEvent.click(screen.getAllByRole("button", { name: "common.save" })[0]),
    });
  });

  it("System settings", () => runScenario({
    ui: <SystemSettingsSection groups={["operation"]} />, field: () => screen.getAllByRole("spinbutton")[0], typed: "42", fresh: "7",
    get: m.systemSettings, update: m.saveSystemSettings, first: sys("v1", 5), second: sys("v2", 7), ok: sys("v3", 42),
    version: (c) => c[1],
  }));

  it("System settings: grace period of a pending HA sync (Settings > Notifications, P2-02)", () => runScenario({
    ui: <SystemSettingsSection groups={["notifications"]} />, field: () => screen.getByRole("spinbutton"), typed: "48", fresh: "36",
    get: m.systemSettings, update: m.saveSystemSettings, first: syncGrace("v1", 24), second: syncGrace("v2", 36), ok: syncGrace("v3", 48),
    version: (c) => c[1],
  }));

  it("Cleanup settings (governance lists)", () => runScenario({
    ui: <CleanupSettings />, field: () => screen.getAllByRole("textbox")[0], typed: "10.0.0.0/8", fresh: "192.168.0.0/16",
    get: m.getGovernance, update: m.updateCleanupSettings, first: governance("v1"), second: governance("v2", ["192.168.0.0/16"]), ok: governance("v3", ["10.0.0.0/8"]),
    version: (c) => (c[0] as { expected_version?: string }).expected_version,
  }));

  it("Update check (feed address)", async () => {
    m.updaterStatus.mockResolvedValue({ current: "1.43.0", latest: null, update_available: false, release_url: null, checked_at: null, error: null, updater_available: false, job: null, log: [] });
    const feed = (version: string, url: string) => ({ enabled: true, feed_url: url, managed_by_server: false, version });
    return runScenario({
      ui: <OpnexusUpdateSection />, field: () => screen.getByDisplayValue(/https:\/\/(updates|other)/) , typed: "https://other.example/feed.json", fresh: "https://updates.example/new.json",
      get: m.updateCheck, update: m.updateUpdateCheck, first: feed("v1", "https://updates.example/feed.json"), second: feed("v2", "https://updates.example/new.json"), ok: feed("v3", "https://other.example/feed.json"),
      version: (c) => (c[0] as { expected_version?: string }).expected_version,
      save: () => fireEvent.click(screen.getByRole("button", { name: "settings.update.feedSave" })),
    });
  });
});

// The field is there before the server's first answer is applied; typing earlier would be overwritten by that answer
// (form not dirty, Save disabled - the rare failure of "a save without a known version sends none"). The fields sit in a
// fieldset that is disabled until the answer is applied (the default 15 equals the fixture, so the value proves nothing).
async function loadedIdleField() {
  const field = await waitFor(() => screen.getAllByRole("spinbutton")[0]);
  await waitFor(() => expect(field).toBeEnabled());
  return field;
}

describe("Settings forms without a version stay usable (older server)", () => {
  it("a save without a known version sends none", async () => {
    m.getGuiAccess.mockResolvedValue({ ...gui("x", 15), version: undefined });
    m.updateGuiAccess.mockResolvedValue(gui("v2", 20));
    render(<GuiAccessSection />);
    fireEvent.change(await loadedIdleField(), { target: { value: "20" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.updateGuiAccess).toHaveBeenCalledTimes(1));
    expect(m.updateGuiAccess.mock.calls[0][0]).not.toHaveProperty("expected_version");
  });

  it("the plain 'changed in the meantime' answer (nobody known) shows the notice without a name", async () => {
    m.getGuiAccess.mockResolvedValue(gui("v1", 15));
    m.updateGuiAccess.mockRejectedValue(generic());
    render(<GuiAccessSection />);
    fireEvent.change(await loadedIdleField(), { target: { value: "20" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    expect(await screen.findByTestId("edit-conflict")).toHaveTextContent("editConflict.unknown");
  });

  it("another failure (not a conflict) keeps showing the normal error and no notice", async () => {
    m.getGuiAccess.mockResolvedValue(gui("v1", 15));
    m.updateGuiAccess.mockRejectedValue(new ApiError(500, "boom", "SOMETHING_BROKE"));
    render(<GuiAccessSection />);
    fireEvent.change(await loadedIdleField(), { target: { value: "20" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    expect(await screen.findByText("err:SOMETHING_BROKE")).toBeInTheDocument();
    expect(screen.queryByTestId("edit-conflict")).toBeNull();
  });

  it("a successful save puts the version of the answer into the next save", async () => {
    m.getGuiAccess.mockResolvedValue(gui("v1", 15));
    m.updateGuiAccess.mockResolvedValueOnce(gui("v2", 20)).mockResolvedValueOnce(gui("v3", 25));
    render(<GuiAccessSection />);
    fireEvent.change(await loadedIdleField(), { target: { value: "20" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.updateGuiAccess).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(screen.getByRole("button", { name: "common.save" })).toBeDisabled());   // answer applied, form clean again
    fireEvent.change(screen.getAllByRole("spinbutton")[0], { target: { value: "25" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.updateGuiAccess).toHaveBeenCalledTimes(2));
    expect(m.updateGuiAccess.mock.calls[0][0].expected_version).toBe("v1");
    expect(m.updateGuiAccess.mock.calls[1][0].expected_version).toBe("v2");
  });
});

describe("Duty switches and cleanup lists share one governance object", () => {
  it("a duty switch sends the governance version, and a refusal reverts the switch and shows the notice", async () => {
    m.getOidcSettings.mockResolvedValue(oidc("o1", "SSO"));
    m.getGovernance.mockResolvedValue(governance("g1"));
    m.updateGovernance.mockRejectedValueOnce(conflict());
    render(<GovernanceSwitches part="duties" />);
    const toggle = (await screen.findByLabelText("sso.operatorsDeploy")) as HTMLInputElement;
    await waitFor(() => expect(toggle.checked).toBe(true));
    fireEvent.click(toggle);
    await waitFor(() => expect(m.updateGovernance).toHaveBeenCalledWith(false, "g1"));
    const notice = await screen.findByTestId("edit-conflict");
    expect(notice).toHaveTextContent("alice");
    expect(toggle.checked).toBe(true);                                         // switched back: the server still has the old value
    m.getGovernance.mockResolvedValue({ ...governance("g2"), operators_may_deploy: false });
    fireEvent.click(within(notice).getByRole("button", { name: "editConflict.reload" }));
    await waitFor(() => expect(screen.queryByTestId("edit-conflict")).toBeNull());
    expect(toggle.checked).toBe(false);                                        // the current value
    m.updateGovernance.mockResolvedValue({ ...governance("g3"), operators_may_deploy: true });
    fireEvent.click(toggle);
    await waitFor(() => expect(m.updateGovernance).toHaveBeenLastCalledWith(true, "g2"));
  });

  it("the comment switch sends the version too", async () => {
    m.getOidcSettings.mockResolvedValue(oidc("o1", "SSO"));
    m.getGovernance.mockResolvedValue(governance("g1"));
    m.setRequireDeployComment.mockResolvedValue({ ...governance("g2"), require_deploy_comment: true });
    render(<GovernanceSwitches part="duties" />);
    const toggle = (await screen.findByLabelText("sso.requireComment")) as HTMLInputElement;
    await waitFor(() => expect(m.getGovernance).toHaveBeenCalled());
    fireEvent.click(toggle);
    await waitFor(() => expect(m.setRequireDeployComment).toHaveBeenCalledWith(true, "g1"));
  });

  it("after a duty switch was saved, the cleanup lists on the same page do not clash with that save", async () => {
    m.getOidcSettings.mockResolvedValue(oidc("o1", "SSO"));
    m.getGovernance.mockResolvedValue(governance("g1"));
    m.updateGovernance.mockResolvedValue({ ...governance("g2"), operators_may_deploy: false });
    m.updateCleanupSettings.mockResolvedValue(governance("g3", ["10.0.0.0/8"]));
    render(<><GovernanceSwitches part="duties" /><CleanupSettings /></>);
    const toggle = (await screen.findByLabelText("sso.operatorsDeploy")) as HTMLInputElement;
    const sources = await waitFor(() => screen.getByDisplayValue("172.16.0.0/12"));
    fireEvent.click(toggle);
    await waitFor(() => expect(m.updateGovernance).toHaveBeenCalledWith(false, "g1"));
    fireEvent.change(sources, { target: { value: "10.0.0.0/8" } });
    fireEvent.click(screen.getAllByRole("button", { name: "common.save" }).at(-1) as HTMLElement);
    await waitFor(() => expect(m.updateCleanupSettings).toHaveBeenCalledTimes(1));
    expect(m.updateCleanupSettings.mock.calls[0][0].expected_version).toBe("g2");     // not "g1": that would be a clash with the user's own save
    expect(screen.queryByTestId("edit-conflict")).toBeNull();
  });

  it("and the other way round: the duty switch follows a saved cleanup list", async () => {
    m.getOidcSettings.mockResolvedValue(oidc("o1", "SSO"));
    m.getGovernance.mockResolvedValue(governance("g1"));
    m.updateCleanupSettings.mockResolvedValue(governance("g2", ["10.0.0.0/8"]));
    m.updateGovernance.mockResolvedValue({ ...governance("g3"), operators_may_deploy: false });
    render(<><GovernanceSwitches part="duties" /><CleanupSettings /></>);
    const toggle = (await screen.findByLabelText("sso.operatorsDeploy")) as HTMLInputElement;
    const sources = await waitFor(() => screen.getByDisplayValue("172.16.0.0/12"));
    fireEvent.change(sources, { target: { value: "10.0.0.0/8" } });
    const cleanupSave = () => screen.getAllByRole("button", { name: "common.save" }).at(-1) as HTMLElement;
    fireEvent.click(cleanupSave());
    await waitFor(() => expect(m.updateCleanupSettings).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(cleanupSave()).toBeDisabled());
    fireEvent.click(toggle);
    await waitFor(() => expect(m.updateGovernance).toHaveBeenCalledWith(false, "g2"));
  });

  it("a cleanup form that missed an outside change keeps its old version and still reports the conflict", async () => {
    m.getOidcSettings.mockResolvedValue(oidc("o1", "SSO"));
    m.getGovernance.mockResolvedValueOnce(governance("g0")).mockResolvedValue(governance("g1"));   // the duty section loaded later than the lists
    m.updateGovernance.mockResolvedValue({ ...governance("g2"), operators_may_deploy: false });
    m.updateCleanupSettings.mockRejectedValue(conflict());
    render(<><CleanupSettings /><GovernanceSwitches part="duties" /></>);
    const toggle = (await screen.findByLabelText("sso.operatorsDeploy")) as HTMLInputElement;
    const sources = await waitFor(() => screen.getByDisplayValue("172.16.0.0/12"));
    await waitFor(() => expect(m.getGovernance).toHaveBeenCalledTimes(2));
    fireEvent.click(toggle);                                                                         // saved against g1; the lists still hold g0
    await waitFor(() => expect(m.updateGovernance).toHaveBeenCalledWith(false, "g1"));
    fireEvent.change(sources, { target: { value: "10.0.0.0/8" } });
    fireEvent.click(screen.getAllByRole("button", { name: "common.save" })[0]);
    await waitFor(() => expect(m.updateCleanupSettings).toHaveBeenCalledTimes(1));
    expect(m.updateCleanupSettings.mock.calls[0][0].expected_version).toBe("g0");
    expect(await screen.findByTestId("edit-conflict")).toBeInTheDocument();
  });
});

describe("Roles", () => {
  const role = (version: string, name: string, permissions: string[]) => ({
    key: "auditor", name, description: "reads", builtin: false, permissions, accounts: 0, sso_groups: 0, updated_at: null, updated_by: "admin", version,
  });
  const catalogue = [
    { name: "hosts.read", area: "hosts", tier: "read", secret: false, admin_only: false },
    { name: "policy.read", area: "policy", tier: "read", secret: false, admin_only: false },
  ];

  beforeEach(() => { m.listPermissions.mockResolvedValue(catalogue); });

  async function open() {
    render(<RolesSection />);
    const row = (await screen.findByText("Auditor")).closest("tr, li, [role='row']") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: "accessRoles.edit" }));
    return screen.findByLabelText("accessRoles.fieldName");
  }

  it("sends the version of the role, shows the notice on a refusal, keeps the input, and reloads the current role", async () => {
    m.listRoles.mockResolvedValue([role("v1", "Auditor", ["hosts.read"])]);
    m.updateRole.mockRejectedValueOnce(conflict());
    const name = (await open()) as HTMLInputElement;
    fireEvent.change(name, { target: { value: "Auditor 2" } });
    fireEvent.click(screen.getByLabelText(/accessRoles.perm.policy.read/));
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.updateRole).toHaveBeenCalledTimes(1));
    expect(m.updateRole.mock.calls[0][0]).toBe("auditor");
    expect(m.updateRole.mock.calls[0][1]).toMatchObject({ name: "Auditor 2", permissions: ["hosts.read", "policy.read"], expected_version: "v1" });
    const notice = await screen.findByTestId("edit-conflict");
    expect(notice).toHaveTextContent("alice");
    expect(name.value).toBe("Auditor 2");                                                                   // typed input stays
    expect((screen.getByLabelText(/accessRoles.perm.policy.read/) as HTMLInputElement).checked).toBe(true);

    m.listRoles.mockResolvedValue([role("v2", "Looker", ["hosts.read"])]);
    fireEvent.click(within(notice).getByRole("button", { name: "editConflict.reload" }));
    await waitFor(() => expect(screen.queryByTestId("edit-conflict")).toBeNull());
    expect(name.value).toBe("Looker");
    expect((screen.getByLabelText(/accessRoles.perm.policy.read/) as HTMLInputElement).checked).toBe(false);

    m.updateRole.mockResolvedValue(role("v3", "Looker 2", ["hosts.read"]));
    fireEvent.change(name, { target: { value: "Looker 2" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.updateRole).toHaveBeenCalledTimes(2));
    expect(m.updateRole.mock.calls[1][1]).toMatchObject({ name: "Looker 2", expected_version: "v2" });
  });

  it("a new role is created without a version", async () => {
    m.listRoles.mockResolvedValue([role("v1", "Auditor", ["hosts.read"])]);
    m.createRole.mockResolvedValue(role("v1", "New", []));
    render(<RolesSection />);
    fireEvent.click(await screen.findByRole("button", { name: /accessRoles.new/ }));
    fireEvent.change(await screen.findByLabelText("accessRoles.fieldName"), { target: { value: "New" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.createRole).toHaveBeenCalledTimes(1));
    expect(m.createRole.mock.calls[0][0]).not.toHaveProperty("expected_version");
  });

  it("when the role is gone after the reload the notice says so", async () => {
    m.listRoles.mockResolvedValue([role("v1", "Auditor", ["hosts.read"])]);
    m.updateRole.mockRejectedValueOnce(conflict());
    const name = (await open()) as HTMLInputElement;
    fireEvent.change(name, { target: { value: "Auditor 2" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    const notice = await screen.findByTestId("edit-conflict");
    m.listRoles.mockResolvedValue([]);
    fireEvent.click(within(notice).getByRole("button", { name: "editConflict.reload" }));
    expect(await within(screen.getByTestId("edit-conflict")).findByText(/editConflict.gone/)).toBeInTheDocument();
    expect(name.value).toBe("Auditor 2");
  });
});
