import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// 1.47 A-11: Settings > Backup & export > Git export. Off by default; the token and the SSH key are write-only (typed, sent once, never shown again);
// without the right "backups.settings" the buttons are locked with the reason; the status shows codes in plain words.
const m = vi.hoisted(() => ({ getGitExport: vi.fn(), updateGitExport: vi.fn(), runGitExport: vi.fn(), me: vi.fn() }));
const toasts = vi.hoisted(() => ({ shown: [] as string[][] }));
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", setLanguage: () => {},
  errorMessage: (e: unknown) => `err:${(e as { code?: string }).code ?? (e as Error).message}`,
}));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: (text: string, kind: string) => toasts.shown.push([text, kind]) }) }));

import { ApiError } from "@/lib/api";
import { GitExportSection } from "@/components/GitExportSection";
import { forgetPermissions } from "@/lib/usePermissions";

const SECRET = "ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8";
const cfg = (over: Record<string, unknown> = {}) => ({
  enabled: false, remote_url: null, remote_branch: "main", auth_kind: "none", auth_user: null, token_set: false, ssh_key_set: false, last_run_at: null, last_ok_at: null,
  last_commits: 0, last_error: null, push_pending: false, last_push_at: null, last_push_error: null, git_available: true, hosts: [], version: "v1", ...over,
});
const host = (over: Record<string, unknown> = {}) => ({ host_id: "h1", host_name: "fw-a", last_commit: "abc1234567", last_commit_at: "2026-12-19T03:00:00Z", last_run_at: "2026-12-19T03:00:00Z", last_error: null, commits: 3, ...over });
const admin = ["backups.settings", "settings.view"];

async function open(config: ReturnType<typeof cfg>, permissions: string[] = admin) {
  m.me.mockResolvedValue({ authenticated: true, permissions });
  m.getGitExport.mockResolvedValue(config);
  render(<GitExportSection />);
  await screen.findByText("gitExport.title");
}
const save = () => screen.getByRole("button", { name: "common.save" });
const runNow = () => screen.getByRole("button", { name: "gitExport.runNow" });

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  toasts.shown.length = 0;
  forgetPermissions();
  m.me.mockResolvedValue({ authenticated: true, permissions: admin });
});

describe("Git export section", () => {
  it("is off by default: the box is not ticked, Save and Export now are grey", async () => {
    await open(cfg());
    expect(screen.getByRole("checkbox", { name: "gitExport.enabled" })).not.toBeChecked();
    expect(save()).toBeDisabled();
    expect(runNow()).toBeDisabled();
    expect(screen.getByText("gitExport.neverRun")).toBeInTheDocument();
  });

  it("is not there when the settings cannot be read (not an administrator)", async () => {
    m.getGitExport.mockRejectedValue(new ApiError(403, "no"));
    const { container } = render(<GitExportSection />);
    await waitFor(() => expect(container).toBeEmptyDOMElement());
  });

  it("switching it on saves with the version and sends neither a token nor a key that was not typed", async () => {
    await open(cfg());
    m.updateGitExport.mockResolvedValue(cfg({ enabled: true, version: "v2" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "gitExport.enabled" }));
    fireEvent.click(save());
    await waitFor(() => expect(m.updateGitExport).toHaveBeenCalledTimes(1));
    const sent = m.updateGitExport.mock.calls[0][0];
    expect(sent).toMatchObject({ enabled: true, remote_url: "", remote_branch: "main", auth_kind: "none", expected_version: "v1" });
    expect(sent).not.toHaveProperty("token");
    expect(sent).not.toHaveProperty("ssh_key");
    await waitFor(() => expect(save()).toBeDisabled());
    expect(toasts.shown[0]).toEqual(["gitExport.saved", "success"]);
  });

  it("the token is typed in a password field, sent once and never shown again", async () => {
    await open(cfg({ enabled: true, remote_url: "https://git.example.test/team/fw.git", auth_kind: "token", auth_user: "svc" }));
    const field = screen.getByPlaceholderText("") as HTMLInputElement;
    expect(field.type).toBe("password");
    m.updateGitExport.mockResolvedValue(cfg({ enabled: true, remote_url: "https://git.example.test/team/fw.git", auth_kind: "token", auth_user: "svc", token_set: true, version: "v2" }));
    fireEvent.change(field, { target: { value: SECRET } });
    fireEvent.click(save());
    await waitFor(() => expect(m.updateGitExport).toHaveBeenCalled());
    expect(m.updateGitExport.mock.calls[0][0]).toMatchObject({ token: SECRET, auth_user: "svc" });
    await waitFor(() => expect(screen.getByPlaceholderText("auditExport.keep")).toHaveValue(""));
    expect(document.body.innerHTML).not.toContain(SECRET);
    expect(screen.getByText(/gitExport.token .*auditExport.isSet/)).toBeInTheDocument();
  });

  it("an SSH key is sent once and the field is empty afterwards", async () => {
    await open(cfg({ enabled: true, remote_url: "ssh://git@git.example.test/team/fw.git", auth_kind: "ssh_key" }));
    const key = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----";
    m.updateGitExport.mockResolvedValue(cfg({ enabled: true, remote_url: "ssh://git@git.example.test/team/fw.git", auth_kind: "ssh_key", ssh_key_set: true, version: "v2" }));
    fireEvent.change(screen.getByPlaceholderText("-----BEGIN OPENSSH PRIVATE KEY-----"), { target: { value: key } });
    fireEvent.click(save());
    await waitFor(() => expect(m.updateGitExport).toHaveBeenCalled());
    expect(m.updateGitExport.mock.calls[0][0]).toMatchObject({ ssh_key: key });
    await waitFor(() => expect(screen.getByPlaceholderText("auditExport.keep")).toHaveValue(""));
    expect(document.body.innerHTML).not.toContain("BEGIN OPENSSH PRIVATE KEY-----\nabc");
  });

  it("the buttons are locked with the reason for an account without the right to change it", async () => {
    await open(cfg({ enabled: true }), ["settings.view"]);
    expect(save()).toBeDisabled();
    expect(runNow()).toBeDisabled();
    await waitFor(() => expect(screen.getAllByRole("group", { name: /permissionLock.label/ }).length).toBe(2));
  });

  it("Export now runs the export, tells the counts and reloads the status", async () => {
    await open(cfg({ enabled: true }));
    m.runGitExport.mockResolvedValue({ enabled: true, hosts: 1, committed: 2, unchanged: 0, skipped: 0, failed: 0, pushed: null, push_error: null, error: null });
    m.getGitExport.mockResolvedValue(cfg({ enabled: true, last_run_at: "2026-12-19T03:00:00Z", last_commits: 2, version: "v1", hosts: [host()] }));
    fireEvent.click(runNow());
    await waitFor(() => expect(m.runGitExport).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(screen.getByText("fw-a")).toBeInTheDocument());
    expect(toasts.shown[0][1]).toBe("success");
    expect(toasts.shown[0][0]).toContain('"committed":2');
  });

  it("shows what went wrong in plain words and reports a failed run as a failure", async () => {
    await open(cfg({
      enabled: true, last_run_at: "2026-12-19T03:00:00Z", last_push_error: "push_auth", hosts: [host({ last_error: "secret_found" }), host({ host_id: "h2", host_name: "fw-b" })],
    }));
    expect(screen.getByText("gitExport.error.secret_found")).toBeInTheDocument();
    expect(screen.getByText("gitExport.error.push_auth")).toBeInTheDocument();
    m.runGitExport.mockResolvedValue({ enabled: true, hosts: 2, committed: 0, unchanged: 0, skipped: 0, failed: 1, pushed: null, push_error: null, error: null });
    fireEvent.click(runNow());
    await waitFor(() => expect(toasts.shown[0][1]).toBe("danger"));
  });

  it("says it is working while the export runs, and names the push failure in the toast and not only in the status", async () => {
    await open(cfg({ enabled: true }));
    let finish: (v: unknown) => void = () => {};
    m.runGitExport.mockReturnValue(new Promise((resolve) => { finish = resolve; }));
    m.getGitExport.mockResolvedValue(cfg({ enabled: true, last_push_error: "push_network" }));
    fireEvent.click(runNow());
    expect(await screen.findByTestId("git-working")).toHaveTextContent("gitExport.working");
    finish({ enabled: true, hosts: 1, committed: 0, unchanged: 0, skipped: 0, failed: 0, pushed: false, push_error: "push_network", error: null });
    await waitFor(() => expect(toasts.shown[0][1]).toBe("danger"));
    expect(toasts.shown[0][0]).toContain("gitExport.error.push_network");
    await waitFor(() => expect(screen.queryByTestId("git-working")).toBeNull());
  });

  it("says why Export now is grey: the export is off, or there are unsaved changes", async () => {
    await open(cfg());
    expect(screen.getByTestId("git-run-hint")).toHaveTextContent("gitExport.runNowOff");
    fireEvent.click(screen.getByRole("checkbox", { name: "gitExport.enabled" }));
    expect(screen.getByTestId("git-run-hint")).toHaveTextContent("gitExport.runNowOff");
  });

  it("warns when the git program is missing", async () => {
    await open(cfg({ enabled: true, git_available: false }));
    expect(screen.getByRole("alert")).toHaveTextContent("gitExport.gitMissing");
  });

  it("an address the server refuses keeps the form and shows the error", async () => {
    await open(cfg({ enabled: true }));
    m.updateGitExport.mockRejectedValue(new ApiError(422, "bad", "GIT_EXPORT_REMOTE_INVALID"));
    fireEvent.change(screen.getAllByRole("textbox")[0], { target: { value: "http://nope" } });
    fireEvent.click(save());
    expect(await screen.findByText("err:GIT_EXPORT_REMOTE_INVALID")).toBeInTheDocument();
    expect((screen.getAllByRole("textbox")[0] as HTMLInputElement).value).toBe("http://nope");
  });
});
