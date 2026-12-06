import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// R23 (1.43): saving a device group sends the version of the group and reports "changed in the meantime".
const m = vi.hoisted(() => ({
  listGroups: vi.fn(), listHosts: vi.fn(), listRules: vi.fn(), listAliases: vi.fn(), previewGroup: vi.fn(), updateGroup: vi.fn(), createGroup: vi.fn(), deleteGroup: vi.fn(),
}));
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  locale: "en-GB",
  language: "en",
  errorMessage: (e: unknown) => `err:${(e as { code?: string }).code ?? (e as Error).message}`,
}));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams() }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));

import { ApiError } from "@/lib/api";
import GroupsPage from "../page";

const group = (version: string, name: string, hostIds: string[]) => ({ id: "g1", name, description: "", host_ids: hostIds, version });
const hosts = [{ id: "h1", name: "fw-1", enabled: true }, { id: "h2", name: "fw-2", enabled: true }];
const impact = { token: "tok-1", added_members: [], removed_members: [], rules: [], aliases: [], nat: [] };
const conflict = () => new ApiError(409, "changed", "EDIT_CONFLICT_BY", { by: "alice", at: "2026-12-04T10:30:00Z" });

async function openEdit() {
  render(<GroupsPage />);
  fireEvent.click(await screen.findByRole("button", { name: /groups.editAria/ }));
  return (await screen.findByPlaceholderText("groups.namePlaceholder")) as HTMLInputElement;
}
/** Two steps: check the impact, then save. */
async function submit() {
  fireEvent.click(screen.getByRole("button", { name: "groups.checkImpact" }));
  fireEvent.click(await screen.findByRole("button", { name: "groups.save" }));
}

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  m.listGroups.mockResolvedValue([group("v1", "Branches", ["h1"])]);
  m.listHosts.mockResolvedValue(hosts);
  m.listRules.mockResolvedValue([]);
  m.listAliases.mockResolvedValue([]);
  m.previewGroup.mockResolvedValue(impact);
});

describe("Device group save (R23)", () => {
  it("sends the preview token and the version of the group", async () => {
    m.updateGroup.mockResolvedValue(group("v2", "Branches 2", ["h1"]));
    const name = await openEdit();
    fireEvent.change(name, { target: { value: "Branches 2" } });
    await submit();
    await waitFor(() => expect(m.updateGroup).toHaveBeenCalledTimes(1));
    expect(m.updateGroup.mock.calls[0].slice(0, 1)).toEqual(["g1"]);
    expect(m.updateGroup.mock.calls[0][2]).toBe("tok-1");
    expect(m.updateGroup.mock.calls[0][3]).toBe("v1");
  });

  it("a refusal shows who saved first and keeps the typed name and the chosen hosts", async () => {
    m.updateGroup.mockRejectedValue(conflict());
    const name = await openEdit();
    fireEvent.change(name, { target: { value: "Branches 2" } });
    fireEvent.click(screen.getByLabelText(/fw-2/));
    await submit();
    const notice = await screen.findByTestId("edit-conflict");
    expect(notice).toHaveTextContent("alice");
    expect(name.value).toBe("Branches 2");
    expect((screen.getByLabelText(/fw-2/) as HTMLInputElement).checked).toBe(true);
    expect(screen.queryByText(/err:EDIT_CONFLICT_BY/)).toBeNull();
  });

  it("'Reload' fetches the group as it is now (new member list included) and the next save uses the new version", async () => {
    m.updateGroup.mockRejectedValueOnce(conflict());
    const name = await openEdit();
    fireEvent.change(name, { target: { value: "Branches 2" } });
    await submit();
    const notice = await screen.findByTestId("edit-conflict");
    m.listGroups.mockResolvedValue([group("v2", "Branches (renamed)", ["h1", "h2"])]);
    fireEvent.click(within(notice).getByRole("button", { name: "editConflict.reload" }));
    await waitFor(() => expect(screen.queryByTestId("edit-conflict")).toBeNull());
    await waitFor(() => expect((screen.getByPlaceholderText("groups.namePlaceholder") as HTMLInputElement).value).toBe("Branches (renamed)"));
    expect((screen.getByLabelText(/fw-2/) as HTMLInputElement).checked).toBe(true);
    m.updateGroup.mockResolvedValue(group("v3", "Branches (renamed) 2", ["h1", "h2"]));
    fireEvent.change(screen.getByPlaceholderText("groups.namePlaceholder"), { target: { value: "Branches (renamed) 2" } });
    await submit();
    await waitFor(() => expect(m.updateGroup).toHaveBeenCalledTimes(2));
    expect(m.updateGroup.mock.calls[1][3]).toBe("v2");
  });

  it("a new group is created without a version", async () => {
    m.createGroup.mockResolvedValue(group("v1", "New", []));
    render(<GroupsPage />);
    fireEvent.click(await screen.findByRole("button", { name: /groups\.new$/ }));
    fireEvent.change(await screen.findByPlaceholderText("groups.namePlaceholder"), { target: { value: "New" } });
    fireEvent.click(screen.getByRole("button", { name: "groups.save" }));
    await waitFor(() => expect(m.createGroup).toHaveBeenCalledTimes(1));
    expect(m.updateGroup).not.toHaveBeenCalled();
  });

  it("when the group is gone after the reload the notice says so", async () => {
    m.updateGroup.mockRejectedValue(conflict());
    const name = await openEdit();
    fireEvent.change(name, { target: { value: "Branches 2" } });
    await submit();
    const notice = await screen.findByTestId("edit-conflict");
    m.listGroups.mockResolvedValue([]);
    fireEvent.click(within(notice).getByRole("button", { name: "editConflict.reload" }));
    expect(await within(screen.getByTestId("edit-conflict")).findByText(/editConflict.gone/)).toBeInTheDocument();
    expect(name.value).toBe("Branches 2");
  });
});
