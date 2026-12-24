import { configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

configure({ asyncUtilTimeout: 1500 });

let held: string[];
let search = "";
const listCategories = vi.fn();
const createCategory = vi.fn();
const dep = (status: string) => ({ host_id: "h1", host_name: "fw1", status, revert_deadline: null, message: null });
const category = (over: Record<string, unknown> = {}) => ({
  id: "c1", name: "Office", color: "3366ff", created_at: "c", updated_at: "u1", target_host_ids: ["h1"], target_group_ids: [],
  effective_host_ids: ["h1"], workflow_state: "synced",
  workflow_counts: { targets: 1, active_targets: 1, changes: 0, pending: 0, errors: 0, retained: 0 }, deployments: [dep("success")], ...over,
});

vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams(search) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: !held.some((p) => /\.(write|prepare|operate|manage|deploy)$/.test(p)) }),
    listCategories: (...a: unknown[]) => listCategories(...a),
    createCategory: (...a: unknown[]) => createCategory(...a),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw1", status: "online", enabled: true }]),
    listGroups: () => Promise.resolve([]),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";
import { setViewport } from "@/test/viewport";
import CategoriesPage from "../page";

beforeEach(() => {
  forgetPermissions(); resetApprovalStore(); setViewport(1440);
  search = ""; held = ["hosts.read", "policy.read", "policy.write", "policy.deploy"];
  listCategories.mockReset(); listCategories.mockResolvedValue([category()]);
  createCategory.mockReset(); createCategory.mockResolvedValue(category());
});

describe("the categories page (1.47, B-1a)", () => {
  it("lists a category with its name, colour and the state per firewall", async () => {
    render(<CategoriesPage />);
    expect(await screen.findByText("Office")).toBeInTheDocument();
    expect(screen.getByText("#3366ff")).toBeInTheDocument();
    expect(screen.getAllByText("fw1").length).toBeGreaterThan(0);
  });

  it("shows only the category named in the address (a search hit or a dashboard link)", async () => {
    search = "category=c2";
    listCategories.mockResolvedValue([category(), category({ id: "c2", name: "Guests", color: "" })]);
    render(<CategoriesPage />);
    expect(await screen.findByText("Guests")).toBeInTheDocument();
    expect(screen.queryByText("Office")).toBeNull();
    expect(screen.getByText("categories.colorNone")).toBeInTheDocument();
  });

  it("shows the empty state in its own words", async () => {
    listCategories.mockResolvedValue([]);
    render(<CategoriesPage />);
    expect(await screen.findByText("categories.none")).toBeInTheDocument();
  });

  it("without policy.read the list is not shown and the reason is", async () => {
    held = ["hosts.read"];
    render(<CategoriesPage />);
    expect(await screen.findByText("categories.lockRead")).toBeInTheDocument();
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByText("Office")).toBeNull();
  });
});

describe("a role without the right sees why (PermissionLock)", () => {
  it("without policy.write New and Adopt are disabled and carry the lock with the permission named", async () => {
    held = ["hosts.read", "policy.read"];
    render(<CategoriesPage />);
    await screen.findByText("Office");
    await waitFor(() => expect(screen.getByRole("button", { name: /categories\.new/ })).toBeDisabled());
    expect(screen.getByRole("button", { name: /adopt\.button/ })).toBeDisabled();
    const locks = await screen.findAllByRole("group", { name: "permissionLock.label" });
    expect(locks.length).toBe(4);      // New, Adopt, review and delete of the listed category
    locks.forEach((lock) => expect(lock.querySelector("svg")).toHaveAttribute("aria-hidden", "true"));
  });

  it("without policy.deploy the review and delete buttons are disabled and locked, editing is not", async () => {
    held = ["hosts.read", "policy.read", "policy.write"];
    render(<CategoriesPage />);
    const review = await screen.findByRole("button", { name: /rules\.reviewPush/ });
    await waitFor(() => expect(review).toBeDisabled());
    expect(screen.getByRole("button", { name: /rules\.delete/ })).toBeDisabled();
    expect(screen.getByRole("button", { name: /categories\.new/ })).toBeEnabled();
  });

  it("with all rights nothing is locked", async () => {
    render(<CategoriesPage />);
    const create = await screen.findByRole("button", { name: /categories\.new/ });
    await new Promise((r) => setTimeout(r, 50));
    expect(create).toBeEnabled();
    expect(screen.queryAllByRole("group", { name: "permissionLock.label" })).toHaveLength(0);
  });
});

describe("the editor", () => {
  async function openEditor() {
    listCategories.mockResolvedValue([]);
    render(<CategoriesPage />);
    fireEvent.click((await screen.findAllByRole("button", { name: /categories\.new/ }))[0]);
    return await screen.findByPlaceholderText("categories.namePlaceholder");
  }

  it("refuses a colour that is not six hex digits before anything is sent", async () => {
    const name = await openEditor();
    fireEvent.change(name, { target: { value: "Office" } });
    fireEvent.change(screen.getByLabelText("categories.colorHex"), { target: { value: "12345" } });
    expect(await screen.findByText("categories.colorInvalid")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /rules\.saveDraft/ })).toBeDisabled();
  });

  it("sends the name and the colour in lower case, without a hash sign", async () => {
    const name = await openEditor();
    fireEvent.change(name, { target: { value: "Office" } });
    fireEvent.change(screen.getByLabelText("categories.colorHex"), { target: { value: "#AABBCC" } });
    fireEvent.click(screen.getByRole("button", { name: /rules\.saveDraft/ }));
    await waitFor(() => expect(createCategory).toHaveBeenCalledWith({ name: "Office", color: "aabbcc", target_host_ids: [], target_group_ids: [] }));
  });

  it("lets a pasted colour with the hash sign fit into the field (six digits and the '#')", async () => {
    await openEditor();
    expect(screen.getByLabelText("categories.colorHex")).toHaveAttribute("maxlength", "7");
  });

  it("takes a colour from the colour picker", async () => {
    const name = await openEditor();
    fireEvent.change(name, { target: { value: "Guests" } });
    fireEvent.change(screen.getByLabelText("categories.colorPick"), { target: { value: "#ff0000" } });
    expect((screen.getByLabelText("categories.colorHex") as HTMLInputElement).value).toBe("ff0000");
  });
});
