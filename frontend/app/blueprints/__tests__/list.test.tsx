import "@/test/viewport";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import { lang, run } from "@/test/blueprints";

// R20 WP4: the list of blueprints: rows with the groups, "Set up a firewall" and "Edit" as icon actions, delete in the menu with the guard message of the
// server, the note while the switch is off, and the open set-ups (a draft older than 30 days is marked).
const m = vi.hoisted(() => ({ listBlueprints: vi.fn(), listBlueprintRuns: vi.fn(), deleteBlueprint: vi.fn(), getGovernance: vi.fn(), me: vi.fn() }));
const confirmAnswer = vi.hoisted(() => ({ value: true }));
const shown = vi.hoisted(() => [] as [string, string?][]);
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn(), replace: vi.fn() }), usePathname: () => "/blueprints" }));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(confirmAnswer.value) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: (message: string, tone?: string) => shown.push([message, tone]) }) }));

import BlueprintsPage from "../page";
import { forgetPermissions } from "@/lib/usePermissions";
import { resetBlueprintSwitch } from "@/lib/blueprintNav";

const bp = (id: string, name: string, over: Record<string, unknown> = {}) => ({
  id, name, description: `${name} site`, group_ids: ["g1"], groups: [{ id: "g1", name: "Branches" }], hierarchy_group_id: null, hierarchy_group_name: null,
  annotations: {}, options: {}, created_by: "admin", created_at: "2026-12-01T08:00:00Z", updated_at: "2026-12-04T08:00:00Z", version: `v-${id}`, ...over,
});
const ALL = ["policy.read", "policy.write", "policy.deploy", "hosts.manage", "governance.read"];

async function open(permissions = ALL, enabled = true, width = 1440) {
  m.me.mockResolvedValue({ authenticated: true, username: "admin", permissions });
  m.getGovernance.mockResolvedValue({ blueprints_enabled: enabled });
  setViewport(width);
  render(<BlueprintsPage />);
  await screen.findByRole("heading", { level: 1 });
  await act(async () => { await new Promise((r) => setTimeout(r, 30)); });
}

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  shown.length = 0; confirmAnswer.value = true;
  forgetPermissions(); resetBlueprintSwitch();
  m.listBlueprints.mockResolvedValue([bp("b1", "Branch"), bp("b2", "Kiosk", { hierarchy_group_id: "hg", hierarchy_group_name: "Shops" })]);
  m.listBlueprintRuns.mockResolvedValue([]);
  m.deleteBlueprint.mockResolvedValue(undefined);
});

describe("blueprint list", () => {
  it("shows one row per blueprint with its groups, and the two header actions", async () => {
    await open();
    const table = await screen.findByRole("table", { name: "blueprints.list.tableLabel" });
    expect(within(table).getByRole("link", { name: "Branch" })).toHaveAttribute("href", "/blueprints/b1");
    expect(within(table).getAllByText("Branches")).toHaveLength(2);
    expect(within(table).getByText("Shops")).toBeInTheDocument();
    const head = within(screen.getByRole("banner"));
    expect(head.getByRole("link", { name: /blueprints.setup/ })).toHaveAttribute("href", "/blueprints/run/new");
    expect(head.getByRole("link", { name: /blueprints.new/ })).toHaveAttribute("href", "/blueprints/new");
  });

  it("the setup and edit actions of a row are icon links; delete sits in the menu", async () => {
    await open();
    const table = await screen.findByRole("table");
    const rows = within(table).getAllByRole("row");
    const first = rows[1];
    expect(within(first).getByRole("link", { name: "blueprints.setup" })).toHaveAttribute("href", "/blueprints/run/new?blueprint=b1");
    expect(within(first).getByRole("link", { name: "blueprints.edit" })).toHaveAttribute("href", "/blueprints/b1");
    expect(within(first).queryByRole("button", { name: "common.delete" })).toBeNull();   // not next to the main actions
    fireEvent.click(within(first).getByRole("button", { name: "common.moreActions" }));
    expect(await screen.findByRole("menuitem", { name: "common.delete" })).toBeInTheDocument();
  });

  it("deleting asks first, and the guard message of the server is shown when it refuses", async () => {
    m.deleteBlueprint.mockRejectedValueOnce({ code: "BLUEPRINT_RUN_ACTIVE", params: { blueprint: "Branch" } });
    await open();
    const first = within(await screen.findByRole("table")).getAllByRole("row")[1];
    fireEvent.click(within(first).getByRole("button", { name: "common.moreActions" }));
    fireEvent.click(await screen.findByRole("menuitem", { name: "common.delete" }));
    await waitFor(() => expect(m.deleteBlueprint).toHaveBeenCalledWith("b1"));
    await waitFor(() => expect(shown).toContainEqual(["err:BLUEPRINT_RUN_ACTIVE", "danger"]));
    expect(m.listBlueprints).toHaveBeenCalledTimes(1);   // nothing was deleted: the list is not changed
  });

  it("a no to the question deletes nothing", async () => {
    confirmAnswer.value = false;
    await open();
    const first = within(await screen.findByRole("table")).getAllByRole("row")[1];
    fireEvent.click(within(first).getByRole("button", { name: "common.moreActions" }));
    fireEvent.click(await screen.findByRole("menuitem", { name: "common.delete" }));
    await act(async () => { await new Promise((r) => setTimeout(r, 30)); });
    expect(m.deleteBlueprint).not.toHaveBeenCalled();
  });

  it("an account that may only read sees the actions off", async () => {
    await open(["policy.read"]);
    const head = within(screen.getByRole("banner"));
    await waitFor(() => expect(head.getByRole("button", { name: /blueprints.new/ })).toBeDisabled());
    expect(head.getByRole("button", { name: /blueprints.setup/ })).toBeDisabled();
  });

  it("says that blueprints are switched off in the settings, but the page works", async () => {
    await open(ALL, false);
    expect(await screen.findByText(/blueprints.switchedOff$/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "blueprints.switchedOffLink" })).toHaveAttribute("href", "/settings/features");
    expect(await screen.findByRole("table")).toBeInTheDocument();
  });

  it("no such note while the switch is on", async () => {
    await open(ALL, true);
    await screen.findByRole("table");
    expect(screen.queryByText(/blueprints.switchedOff$/)).toBeNull();
  });

  it("an account that may not read policies gets no data and no request", async () => {
    await open(["hosts.read"]);
    expect(await screen.findByText("blueprints.forbidden")).toBeInTheDocument();
    expect(m.listBlueprints).not.toHaveBeenCalled();
  });

  it("lists the open set-ups with a way to continue, and marks a draft older than 30 days", async () => {
    const old = new Date(Date.now() - 40 * 24 * 3600 * 1000).toISOString();
    m.listBlueprintRuns.mockResolvedValue([
      run({ id: "r1", host_name: "fw-a", status: "awaiting_confirm" }), run({ id: "r2", host_name: "fw-b", status: "draft", created_at: old }),
      run({ id: "r3", host_name: "fw-c", status: "succeeded" }),
    ]);
    await open();
    const section = await screen.findByRole("region", { name: "blueprints.list.openRuns" });
    expect(within(section).getByText("fw-a")).toBeInTheDocument();
    expect(within(section).getByText("fw-b")).toBeInTheDocument();
    expect(within(section).queryByText("fw-c")).toBeNull();
    expect(within(section).getAllByText(/blueprints.list.stale/)).toHaveLength(1);
    expect(within(section).getAllByRole("link", { name: "blueprints.openRun.continue" })[0]).toHaveAttribute("href", "/blueprints/run/r1");
  });

  it("the empty list explains what a blueprint is", async () => {
    m.listBlueprints.mockResolvedValue([]);
    await open();
    expect(await screen.findByText("blueprints.list.empty")).toBeInTheDocument();
  });

  it("on a phone the rows are cards (no horizontal scrolling table)", async () => {
    await open(ALL, true, 375);
    await screen.findByText("Branch");
    expect(screen.queryByRole("table")).toBeNull();
  });
});
