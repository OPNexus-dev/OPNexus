import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// R23 (1.43): changing an account's role sends the version of the account and reports "changed in the meantime".
const m = vi.hoisted(() => ({
  listUsers: vi.fn(), me: vi.fn(), listRoles: vi.fn(), updateUserRole: vi.fn(), resetUserPassword: vi.fn(),
}));
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  locale: "en-GB",
  language: "en",
  errorMessage: (e: unknown) => `err:${(e as { code?: string }).code ?? (e as Error).message}`,
}));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => true, useHolds: () => true, usePermissions: () => ({ loaded: true, permissions: new Set<string>(), readOnly: false }) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));

import { ApiError } from "@/lib/api";
import { setViewport } from "@/test/viewport";
import UsersPage from "../page";

const user = (version: string, role: string) => ({ id: "u1", username: "bob", role, created_at: "2026-01-01T00:00:00Z", last_login_at: null, auth_source: "local", version });
const roles = [
  { key: "read_only", name: "read_only", description: "", builtin: true, permissions: [], accounts: 0, sso_groups: 0, updated_at: null, updated_by: "" },
  { key: "operator", name: "operator", description: "", builtin: true, permissions: [], accounts: 0, sso_groups: 0, updated_at: null, updated_by: "" },
  { key: "admin", name: "admin", description: "", builtin: true, permissions: [], accounts: 0, sso_groups: 0, updated_at: null, updated_by: "" },
];
const conflict = () => new ApiError(409, "changed", "EDIT_CONFLICT_BY", { by: "alice", at: "2026-12-04T10:30:00Z" });

async function openEdit() {
  render(<UsersPage />);
  const row = (await screen.findByText("bob")).closest("tr, li, [role='row']") as HTMLElement;
  fireEvent.click(within(row).getByRole("button", { name: "rules.edit" }));
  return (await screen.findAllByRole("combobox")).at(-1) as HTMLSelectElement;
}

beforeEach(() => {
  setViewport(1440);
  Object.values(m).forEach((fn) => fn.mockReset());
  m.me.mockResolvedValue({ username: "admin" });
  m.listRoles.mockResolvedValue(roles);
  m.listUsers.mockResolvedValue([user("v1", "read_only")]);
});

describe("Account role change (R23)", () => {
  it("sends the version of the account with the role", async () => {
    m.updateUserRole.mockResolvedValue(user("v2", "operator"));
    const role = await openEdit();
    fireEvent.change(role, { target: { value: "operator" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.updateUserRole).toHaveBeenCalledWith("u1", "operator", "v1"));
  });

  it("a refusal shows who saved first and keeps the chosen role", async () => {
    m.updateUserRole.mockRejectedValue(conflict());
    const role = await openEdit();
    fireEvent.change(role, { target: { value: "admin" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    const notice = await screen.findByTestId("edit-conflict");
    expect(notice).toHaveTextContent("alice");
    expect(role.value).toBe("admin");
    expect(screen.queryByText(/err:EDIT_CONFLICT_BY/)).toBeNull();
  });

  it("'Reload' opens the account as it is now and the next save uses the new version", async () => {
    m.updateUserRole.mockRejectedValueOnce(conflict());
    const role = await openEdit();
    fireEvent.change(role, { target: { value: "admin" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    const notice = await screen.findByTestId("edit-conflict");
    m.listUsers.mockResolvedValue([user("v2", "operator")]);
    fireEvent.click(within(notice).getByRole("button", { name: "editConflict.reload" }));
    await waitFor(() => expect(screen.queryByTestId("edit-conflict")).toBeNull());
    const fresh = (await screen.findAllByRole("combobox")).at(-1) as HTMLSelectElement;
    expect(fresh.value).toBe("operator");                                       // the role somebody else set
    m.updateUserRole.mockResolvedValue(user("v3", "admin"));
    fireEvent.change(fresh, { target: { value: "admin" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.updateUserRole).toHaveBeenLastCalledWith("u1", "admin", "v2"));
  });

  it("changing only the password does not need (or send) the version of the role", async () => {
    m.resetUserPassword.mockResolvedValue(user("v1", "read_only"));
    await openEdit();
    fireEvent.change(screen.getByPlaceholderText("users.keepPassword"), { target: { value: "a-long-new-password" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.resetUserPassword).toHaveBeenCalledTimes(1));
    expect(m.updateUserRole).not.toHaveBeenCalled();
  });

  it("when the account is gone after the reload the notice says so", async () => {
    m.updateUserRole.mockRejectedValue(conflict());
    const role = await openEdit();
    fireEvent.change(role, { target: { value: "admin" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    const notice = await screen.findByTestId("edit-conflict");
    m.listUsers.mockResolvedValue([]);
    fireEvent.click(within(notice).getByRole("button", { name: "editConflict.reload" }));
    expect(await within(screen.getByTestId("edit-conflict")).findByText(/editConflict.gone/)).toBeInTheDocument();
    expect(role.value).toBe("admin");
  });
});

describe("RV15a N13: the role is saved, the password reset fails", () => {
  it("the second 'Save' neither sends the role again nor the old version: only the password is retried", async () => {
    m.updateUserRole.mockResolvedValue(user("v2", "operator"));
    m.resetUserPassword.mockRejectedValueOnce(new ApiError(400, "weak", "PASSWORD_TOO_WEAK")).mockResolvedValue(user("v2", "operator"));
    const role = await openEdit();
    fireEvent.change(role, { target: { value: "operator" } });
    fireEvent.change(screen.getByPlaceholderText("users.keepPassword"), { target: { value: "correct horse battery" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.resetUserPassword).toHaveBeenCalledTimes(1));
    await screen.findByText(/err:PASSWORD_TOO_WEAK/);
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.resetUserPassword).toHaveBeenCalledTimes(2));
    expect(m.updateUserRole).toHaveBeenCalledTimes(1);
  });

  it("a role changed again after the failed reset is sent with the version the first save returned", async () => {
    m.updateUserRole.mockResolvedValueOnce(user("v2", "operator")).mockResolvedValue(user("v3", "admin"));
    m.resetUserPassword.mockRejectedValueOnce(new ApiError(400, "weak", "PASSWORD_TOO_WEAK"));
    const role = await openEdit();
    fireEvent.change(role, { target: { value: "operator" } });
    fireEvent.change(screen.getByPlaceholderText("users.keepPassword"), { target: { value: "correct horse battery" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await screen.findByText(/err:PASSWORD_TOO_WEAK/);
    fireEvent.change(role, { target: { value: "admin" } });
    fireEvent.change(screen.getByPlaceholderText("users.keepPassword"), { target: { value: "" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.updateUserRole).toHaveBeenCalledTimes(2));
    expect(m.updateUserRole).toHaveBeenLastCalledWith("u1", "admin", "v2");
  });
});
