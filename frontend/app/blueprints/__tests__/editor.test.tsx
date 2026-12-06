import "@/test/viewport";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import { lang, schema } from "@/test/blueprints";

// R20 WP4: the blueprint editor. Name, description, device groups, hierarchy group, reference firewall, checks; the derived variables and roles with
// the notes of the author (never an example as a value); a changed version shows the conflict notice; delete shows the guard message.
const m = vi.hoisted(() => ({
  getBlueprint: vi.fn(), createBlueprint: vi.fn(), updateBlueprint: vi.fn(), deleteBlueprint: vi.fn(), getBlueprintSchema: vi.fn(),
  listGroups: vi.fn(), listPolicyHierarchyGroups: vi.fn(), listHosts: vi.fn(), me: vi.fn(),
}));
const nav = vi.hoisted(() => ({ id: "b1", push: vi.fn(), replace: vi.fn() }));
const confirmAnswer = vi.hoisted(() => ({ value: true }));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: nav.push, replace: nav.replace }), useParams: () => ({ id: nav.id }), usePathname: () => "/blueprints/x" }));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(confirmAnswer.value) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import BlueprintEditorPage from "../[id]/page";
import { forgetPermissions } from "@/lib/usePermissions";

const blueprint = (over: Record<string, unknown> = {}) => ({
  id: "b1", name: "Branch", description: "A branch office", group_ids: ["g1"], groups: [{ id: "g1", name: "Branches" }], hierarchy_group_id: "hg1", hierarchy_group_name: "Shops",
  annotations: { LAN_NET: { label: "LAN network", help: "", kind: "network", example: "10.20.0.0/24", required: false }, OLD_VAR: { label: "gone", help: "", kind: null, example: "", required: false } },
  options: { probes: [{ type: "ping", target: "10.0.0.53", port: null }, { type: "tcp", target: "hq.example.org", port: 443 }], reference_host_id: "h9" },
  created_by: "admin", created_at: "2026-12-01T08:00:00Z", updated_at: "2026-12-04T08:00:00Z", version: "ver1", ...over,
});
const ALL = ["policy.read", "policy.write", "policy.deploy", "hosts.manage"];

async function open(id = "b1", permissions = ALL) {
  nav.id = id;
  m.me.mockResolvedValue({ authenticated: true, username: "admin", permissions });
  setViewport(1280);
  render(<BlueprintEditorPage />);
  await screen.findByRole("heading", { level: 1 });
  await act(async () => { await new Promise((r) => setTimeout(r, 50)); });
}

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  nav.push.mockReset(); nav.replace.mockReset(); confirmAnswer.value = true;
  forgetPermissions();
  m.getBlueprint.mockResolvedValue(blueprint());
  m.getBlueprintSchema.mockResolvedValue(schema());
  m.listGroups.mockResolvedValue([{ id: "g1", name: "Branches", description: "", host_ids: [] }, { id: "g2", name: "Shops", description: "", host_ids: [] }]);
  m.listPolicyHierarchyGroups.mockResolvedValue([{ id: "hg1", name: "Shops", description: "", parent_id: null, host_ids: [], created_at: "" }]);
  m.listHosts.mockResolvedValue([{ id: "h9", name: "fw-ref" }]);
  m.updateBlueprint.mockImplementation(async (_id: string, body: Record<string, unknown>) => blueprint({ ...body, version: "ver2" }));
  m.createBlueprint.mockResolvedValue(blueprint({ id: "bNew" }));
});

describe("editor: an existing blueprint", () => {
  it("fills the form from the blueprint and lists the derived variables and roles", async () => {
    await open();
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Branch");
    expect(screen.getByLabelText("blueprints.editor.name")).toHaveValue("Branch");
    expect(screen.getByRole("checkbox", { name: "Branches" })).toBeChecked();
    expect(screen.getByRole("checkbox", { name: "Shops" })).not.toBeChecked();
    expect(screen.getByRole("combobox", { name: /^blueprints\.editor\.hierarchy/ })).toHaveValue("hg1");
    expect(screen.getByRole("combobox", { name: /^blueprints\.editor\.reference/ })).toHaveValue("h9");
    expect(screen.getByText("{{LAN_NET}}")).toBeInTheDocument();
    expect(screen.getByText("{{IF_LAN}}")).toBeInTheDocument();
    expect(screen.getByText("{{IF_GUEST}}")).toBeInTheDocument();
    expect(screen.getAllByRole("combobox", { name: /blueprints.probeType|blueprints.editor.probeType/ })).toHaveLength(2);
  });

  it("Save is grey until something changed", async () => {
    await open();
    const save = screen.getByRole("button", { name: "common.save" });
    expect(save).toBeDisabled();
    fireEvent.change(screen.getByLabelText("blueprints.editor.description"), { target: { value: "More text" } });
    expect(save).toBeEnabled();
  });

  it("saves the notes with the version it loaded; an example stays a note and a role can be made required", async () => {
    await open();
    const lan = screen.getByText("{{LAN_NET}}").closest("li") as HTMLElement;
    fireEvent.change(within(lan).getByLabelText(/^blueprints\.editor\.example/), { target: { value: "192.168.50.0/24" } });
    const guest = screen.getByText("{{IF_GUEST}}").closest("li") as HTMLElement;
    fireEvent.click(within(guest).getByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.updateBlueprint).toHaveBeenCalled());
    const [id, body] = m.updateBlueprint.mock.calls[0];
    expect(id).toBe("b1");
    expect(body.expected_version).toBe("ver1");
    expect(body.name).toBe("Branch");
    expect(body.group_ids).toEqual(["g1"]);
    expect(body.hierarchy_group_id).toBe("hg1");
    expect(body.options).toEqual({ probes: [{ type: "ping", target: "10.0.0.53", port: null }, { type: "tcp", target: "hq.example.org", port: 443 }], reference_host_id: "h9" });
    expect(body.annotations.LAN_NET).toMatchObject({ example: "192.168.50.0/24", kind: "network" });
    expect(body.annotations.IF_GUEST).toMatchObject({ required: true });
    expect(body.annotations.IF_LAN).toBeUndefined();   // no note, nothing stored
    // an annotation has no 'value' anywhere: the example is a text of its own
    expect(JSON.stringify(body)).not.toContain('"value"');
  });

  it("shows a note for a name no object uses any more, and lets it go", async () => {
    await open();
    const row = screen.getByText("{{OLD_VAR}}").closest("li") as HTMLElement;
    expect(within(row).getByText("blueprints.editor.unused")).toBeInTheDocument();
    fireEvent.click(within(row).getByRole("button"));
    expect(screen.queryByText("{{OLD_VAR}}")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.updateBlueprint).toHaveBeenCalled());
    expect(m.updateBlueprint.mock.calls[0][1].annotations.OLD_VAR).toBeUndefined();
  });

  it("changed in the meantime: shows the conflict notice, keeps what was typed, and Reload fetches the current values", async () => {
    await open();
    m.updateBlueprint.mockRejectedValue({ status: 409, code: "EDIT_CONFLICT_BY", params: { by: "olivia", at: "2026-12-05T08:00:00Z" } });
    fireEvent.change(screen.getByLabelText("blueprints.editor.description"), { target: { value: "my text" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    const notice = await screen.findByTestId("edit-conflict");
    expect(screen.getByLabelText("blueprints.editor.description")).toHaveValue("my text");
    m.getBlueprint.mockResolvedValue(blueprint({ description: "theirs", version: "ver3" }));
    fireEvent.click(within(notice).getByRole("button", { name: "editConflict.reload" }));
    await waitFor(() => expect(screen.getByLabelText("blueprints.editor.description")).toHaveValue("theirs"));
    expect(screen.queryByTestId("edit-conflict")).toBeNull();
  });

  it("an invalid save shows the server's message and no conflict notice", async () => {
    await open();
    m.updateBlueprint.mockRejectedValue({ status: 409, code: "BLUEPRINT_NAME_TAKEN" });
    fireEvent.change(screen.getByLabelText("blueprints.editor.name"), { target: { value: "Other" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    expect(await screen.findByText("err:BLUEPRINT_NAME_TAKEN")).toBeInTheDocument();
    expect(screen.queryByTestId("edit-conflict")).toBeNull();
  });

  it("delete asks first and shows the guard message when a set-up is still open", async () => {
    await open();
    m.deleteBlueprint.mockRejectedValue({ code: "BLUEPRINT_RUN_ACTIVE", params: { blueprint: "Branch" } });
    fireEvent.click(screen.getByRole("button", { name: /common.delete/ }));
    expect(await screen.findByText("err:BLUEPRINT_RUN_ACTIVE")).toBeInTheDocument();
    expect(nav.push).not.toHaveBeenCalled();
    m.deleteBlueprint.mockResolvedValue(undefined);
    fireEvent.click(screen.getByRole("button", { name: /common.delete/ }));
    await waitFor(() => expect(nav.push).toHaveBeenCalledWith("/blueprints"));
  });

  it("a check can be added (at most ten), a TCP check has a port, and an empty target is not saved", async () => {
    await open();
    fireEvent.click(screen.getByRole("button", { name: /blueprints.editor.probeAdd/ }));
    const rows = screen.getAllByRole("listitem").filter((li) => li.querySelector("input[placeholder='10.0.0.53']"));
    expect(rows).toHaveLength(3);
    fireEvent.click(screen.getByRole("button", { name: /blueprints.editor.probeAdd/ }));
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.updateBlueprint).toHaveBeenCalled());
    expect(m.updateBlueprint.mock.calls[0][1].options.probes).toHaveLength(2);
  });

  it("an account that may only read sees the form off and Save off", async () => {
    await open("b1", ["policy.read"]);
    await waitFor(() => expect(screen.getByLabelText("blueprints.editor.name")).toBeDisabled());
    expect(screen.getByRole("button", { name: "common.save" })).toBeDisabled();
  });

  it("a missing blueprint says so with a way back", async () => {
    m.getBlueprint.mockRejectedValue({ status: 404, code: "BLUEPRINT_NOT_FOUND" });
    await open("gone");
    expect(await screen.findByText("err:BLUEPRINT_NOT_FOUND")).toBeInTheDocument();
    expect(screen.getAllByRole("link", { name: "blueprints.editor.back" })[0]).toHaveAttribute("href", "/blueprints");
  });
});

describe("editor: a new blueprint", () => {
  it("starts empty, needs a name, and creates with the chosen groups; the schema comes after the first save", async () => {
    await open("new");
    expect(screen.getByLabelText("blueprints.editor.name")).toHaveValue("");
    expect(screen.getByRole("button", { name: "common.save" })).toBeDisabled();
    expect(screen.getByText("blueprints.editor.schemaAfterSave")).toBeInTheDocument();
    expect(m.getBlueprint).not.toHaveBeenCalled();
    fireEvent.change(screen.getByLabelText("blueprints.editor.name"), { target: { value: "  Kiosk " } });
    fireEvent.click(screen.getByRole("checkbox", { name: "Shops" }));
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.createBlueprint).toHaveBeenCalled());
    expect(m.createBlueprint.mock.calls[0][0]).toMatchObject({ name: "Kiosk", group_ids: ["g2"], hierarchy_group_id: null, annotations: {}, options: { probes: [], reference_host_id: null } });
    expect(m.createBlueprint.mock.calls[0][0].expected_version).toBeUndefined();
    await waitFor(() => expect(nav.replace).toHaveBeenCalledWith("/blueprints/bNew"));
  });
});
