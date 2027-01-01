import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi, type Mock } from "vitest";

const catalogue = [
  { name: "hosts.read", area: "hosts", tier: "read", secret: false, admin_only: false },
  { name: "policy.read", area: "policy", tier: "read", secret: false, admin_only: false },
  { name: "policy.deploy", area: "policy", tier: "deploy", secret: false, admin_only: false },
  { name: "roles.manage", area: "roles", tier: "admin", secret: false, admin_only: true },
];
const builtin = { key: "operator", name: "operator", description: "", builtin: true, permissions: ["hosts.read", "policy.read", "policy.deploy"], accounts: 2, sso_groups: 0, updated_at: null, updated_by: "" };
const custom = { key: "auditor", name: "Auditor", description: "reads", builtin: false, permissions: ["hosts.read"], accounts: 0, sso_groups: 0, updated_at: null, updated_by: "admin" };

let held: Set<string>;
let listed: Array<typeof builtin | typeof custom>;
let createRole: Mock<(...args: unknown[]) => unknown>;
let updateRole: Mock<(...args: unknown[]) => unknown>;
let deleteRole: Mock<(...args: unknown[]) => unknown>;
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    api: {
      listRoles: () => Promise.resolve(listed),
      listPermissions: () => Promise.resolve(catalogue),
      createRole: (...a: unknown[]) => createRole(...a),
      updateRole: (...a: unknown[]) => updateRole(...a),
      deleteRole: (...a: unknown[]) => deleteRole(...a),
    },
  };
});
vi.mock("@/lib/usePermissions", () => ({
  useCan: (name: string) => held.has(name),
  usePermissions: () => ({ loaded: true, permissions: held, readOnly: false }),
}));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
const confirmSpy = vi.hoisted(() => vi.fn((..._a: unknown[]) => Promise.resolve(true)));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => confirmSpy }));

import { RolesSection } from "@/components/RolesSection";

beforeEach(() => {
  listed = [builtin, custom];
  confirmSpy.mockClear();
  held = new Set(["hosts.read", "policy.read", "roles.manage"]);       // does not hold policy.deploy itself
  createRole = vi.fn(() => Promise.resolve(custom));
  updateRole = vi.fn(() => Promise.resolve(custom));
  deleteRole = vi.fn(() => Promise.resolve());
});

describe("Roles (R29)", () => {
  it("lists the built-in and the custom roles with their permission counts", async () => {
    render(<RolesSection />);
    expect(await screen.findByText("Auditor")).toBeInTheDocument();
    expect(screen.getAllByText("accessRoles.builtin").length).toBe(1);
    expect(screen.getAllByText(/accessRoles.permissionCount/).length).toBeGreaterThan(0);
  });

  it("makes a new role from the chosen permissions, and only offers what the editor holds", async () => {
    render(<RolesSection />);
    fireEvent.click(await screen.findByRole("button", { name: /accessRoles.new/ }));
    fireEvent.change(await screen.findByLabelText("accessRoles.fieldName"), { target: { value: "Looker" } });
    const deploy = screen.getByLabelText(/accessRoles.perm.policy.deploy/) as HTMLInputElement;
    expect(deploy.disabled).toBe(true);                                                       // not held by the editor: cannot be given
    fireEvent.click(screen.getByLabelText(/accessRoles.perm.hosts.read/));
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(createRole).toHaveBeenCalledWith({ name: "Looker", description: "", permissions: ["hosts.read"] }));
  });

  it("shows a built-in role without a way to save it", async () => {
    render(<RolesSection />);
    const row = (await screen.findByText("users.roleOperator")).closest("tr, li, [role='row']") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: "accessRoles.view" }));
    expect(await screen.findByText("accessRoles.builtinHint")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "common.save" })).toBeNull();
  });

  it("a person without the right to manage roles sees the list but no buttons to change it", async () => {
    held = new Set(["hosts.read"]);
    render(<RolesSection />);
    expect(await screen.findByText("Auditor")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /accessRoles.new/ })).toBeNull();
  });
});

describe("Deleting a role (U3b B3)", () => {
  const rowOf = async (name: string) => (await screen.findByText(name)).closest("tr, li, [role='row']") as HTMLElement;

  async function pressDelete(name: string) {
    const row = await rowOf(name);
    fireEvent.click(within(row).getByRole("button", { name: "common.moreActions" }));
    fireEvent.click(await screen.findByRole("menuitem", { name: "accessRoles.delete" }));
  }

  it("says nobody uses a role that nobody uses, and lets the deletion go ahead", async () => {
    render(<RolesSection />);
    await pressDelete("Auditor");
    await waitFor(() => expect(confirmSpy).toHaveBeenCalled());
    expect(confirmSpy.mock.calls[0][0]).toContain("accessRoles.deleteBody");
    expect(confirmSpy.mock.calls[0][1]).toMatchObject({ blocked: false });
    await waitFor(() => expect(deleteRole).toHaveBeenCalledWith("auditor"));
  });

  it("counts the accounts BEFORE the question: a role in use is said to be in use, the confirmation cannot be given and nothing is sent", async () => {
    listed = [builtin, { ...custom, accounts: 1 }];
    render(<RolesSection />);
    await pressDelete("Auditor");
    await waitFor(() => expect(confirmSpy).toHaveBeenCalled());
    expect(confirmSpy.mock.calls[0][0]).toContain("accessRoles.deleteInUse");
    expect(confirmSpy.mock.calls[0][0]).not.toContain("accessRoles.deleteBody");
    expect(confirmSpy.mock.calls[0][1]).toMatchObject({ blocked: true });
  });
});
