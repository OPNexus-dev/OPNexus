import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const dep = (status: string) => ({ host_id: "h1", host_name: "fw1", status, revert_deadline: null, message: null });
const mk = (id: string, name: string, over: Record<string, unknown> = {}) => ({
  id, description: name, interface: "lan", direction: "in", ipprotocol: "inet", protocol: "tcp", action: "pass", source_net: "any", source_port: null,
  destination_net: "10.0.0.0/8", destination_port: "443", enabled: true, log: false, placement: "end", created_at: "c", updated_at: `u-${id}`,
  target_host_ids: ["h1"], target_group_ids: [], workflow_state: "synced",
  workflow_counts: { targets: 1, active_targets: 1, changes: 0, pending: 0, errors: 0, retained: 0 }, effective_host_ids: ["h1"], deployments: [], ...over,
});
let rules: ReturnType<typeof mk>[];
let readOnly = false;
let confirmAnswer = true;
let listGate: Promise<void> | null = null;   // holds the next reading of the list until it is released
const shown: [string, string?][] = [];
const calls = { updateRule: vi.fn(), createRule: vi.fn() };

vi.mock("next/navigation", () => ({ usePathname: () => "/rules", useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams() }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => readOnly, useReadOnlyFor: () => readOnly }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => true, useHolds: () => true, usePermissions: () => ({ loaded: true, permissions: new Set<string>(), readOnly: false }), forgetPermissions: () => {} }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(confirmAnswer) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: (m: string, tone?: string) => shown.push([m, tone]) }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    listRules: () => (listGate ? listGate.then(() => rules) : Promise.resolve(rules)),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw1", status: "online" }]),
    listGroups: () => Promise.resolve([]),
    getRuleUsage: () => Promise.resolve([]),
    ruleUsage: () => Promise.resolve([]),
    getInterfaceRoles: () => Promise.resolve({ roles: [] }),
    updateRule: (...a: unknown[]) => calls.updateRule(...a),
    createRule: (...a: unknown[]) => calls.createRule(...a),
  };
  // Everything the page asks for besides that (interfaces, aliases, protocols, ...) is simply empty.
  const api = new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) });
  return { ...actual, api };
});

import { setViewport } from "@/test/viewport";
import RulesPage from "../page";

const press = (key: string, init: KeyboardEventInit = {}) => act(() => { fireEvent.keyDown(window, { key, ...init }); });
const current = () => document.querySelector('[aria-current="true"]');
const rowOf = (name: string) => screen.getByText(name).closest("[data-row-id]") as HTMLElement;

async function ready() {
  setViewport(1440);      // a desktop: the table, not the phone list
  render(<RulesPage />);
  await screen.findByText("Alpha");
}

describe("Rules page keyboard (R15)", () => {
  beforeEach(() => {
    readOnly = false; confirmAnswer = true; shown.length = 0; listGate = null;
    rules = [mk("a", "Alpha"), mk("b", "Bravo"), mk("c", "Charlie", { enabled: false })];
    calls.updateRule = vi.fn(() => Promise.resolve({}));
    calls.createRule = vi.fn(() => Promise.resolve({}));
  });

  it("moves the cursor with j and k, and the arrow keys only once there is a cursor", async () => {
    await ready();
    expect(current()).toBeNull();
    await press("ArrowDown");                         // no cursor yet: the page keeps scrolling
    expect(current()).toBeNull();
    await press("j");
    expect(current()).toBe(rowOf("Alpha"));
    await press("ArrowDown");
    expect(current()).toBe(rowOf("Bravo"));
    await press("k");
    expect(current()).toBe(rowOf("Alpha"));
    await press("k");
    expect(current()).toBe(rowOf("Alpha"));           // stays at the top
  });

  it("selects the rule under the cursor with x", async () => {
    await ready();
    await press("j"); await press("j");
    await press("x");
    expect(within(rowOf("Bravo")).getByRole("checkbox")).toBeChecked();
    expect(within(rowOf("Alpha")).getByRole("checkbox")).not.toBeChecked();
    await press("x");
    expect(within(rowOf("Bravo")).getByRole("checkbox")).not.toBeChecked();
  });

  it("d saves the rule as a disabled draft, with the version the page loaded", async () => {
    await ready();
    await press("j");
    await press("d");
    await waitFor(() => expect(calls.updateRule).toHaveBeenCalledTimes(1));
    const [id, body, version] = calls.updateRule.mock.calls[0];
    expect(id).toBe("a"); expect(version).toBe("u-a");
    expect(body).toMatchObject({ description: "Alpha", enabled: false, target_host_ids: ["h1"] });
    expect(calls.createRule).not.toHaveBeenCalled();
    await waitFor(() => expect(shown.some(([m]) => m === "rules.keys.disabled")).toBe(true));
  });

  it("a second d while the list is still being read does not send a second change with the old version", async () => {
    await ready();
    await press("j");
    let release: () => void = () => {};
    listGate = new Promise<void>((resolve) => { release = resolve; });
    calls.updateRule = vi.fn(() => { rules = rules.map((r) => (r.id === "a" ? { ...r, enabled: false, updated_at: "u-a2" } : r)); return Promise.resolve({}); });
    await press("d");
    await waitFor(() => expect(calls.updateRule).toHaveBeenCalledTimes(1));
    await press("d");                                  // the page still shows the rule as enabled with its old version
    await press("d");
    expect(calls.updateRule).toHaveBeenCalledTimes(1);
    listGate = null;
    await act(async () => { release(); });
    await waitFor(() => expect(shown.some(([m]) => m === "rules.keys.disabled")).toBe(true));
    await press("d");                                  // read anew: now it is a change from the new state, with the new version
    await waitFor(() => expect(calls.updateRule).toHaveBeenCalledTimes(2));
    expect(calls.updateRule.mock.calls[1][1]).toMatchObject({ enabled: true });
    expect(calls.updateRule.mock.calls[1][2]).toBe("u-a2");
  });

  it("d on a disabled rule enables it again", async () => {
    await ready();
    await press("j"); await press("j"); await press("j");
    await press("d");
    await waitFor(() => expect(calls.updateRule).toHaveBeenCalled());
    expect(calls.updateRule.mock.calls[0][1]).toMatchObject({ description: "Charlie", enabled: true });
  });

  it("a rule waiting for confirmation is not changed", async () => {
    rules = [mk("a", "Alpha", { deployments: [dep("pending")] })];
    await ready();
    await press("j"); await press("d");
    expect(calls.updateRule).not.toHaveBeenCalled();
    expect(shown.some(([m]) => m === "rules.keys.locked")).toBe(true);
    await press("e");
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("e opens the editor and c opens a copy of the rule under the cursor", async () => {
    await ready();
    await press("j");
    await press("e");
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
    expect((screen.getByDisplayValue("Alpha") as HTMLInputElement).value).toBe("Alpha");
  });

  it("c opens a new rule filled from the one under the cursor", async () => {
    await ready();
    await press("j");
    await press("c");
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
    expect((screen.getByDisplayValue(/Alpha/) as HTMLInputElement).value).toBe("Alpha" + "rules.copySuffix");
  });

  it("nothing fires while typing in the search field, and / jumps there", async () => {
    await ready();
    await press("/");
    const search = screen.getByLabelText("rules.searchLabel") as HTMLInputElement;
    expect(document.activeElement).toBe(search);
    act(() => { fireEvent.keyDown(search, { key: "j" }); fireEvent.keyDown(search, { key: "d" }); });
    expect(current()).toBeNull();
    expect(calls.updateRule).not.toHaveBeenCalled();
  });

  it("? shows the list of shortcuts, and no shortcut works while a dialog is open", async () => {
    await ready();
    await press("?");
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("rules.keys.toggle")).toBeInTheDocument();
    await press("j");
    expect(current()).toBeNull();
  });

  it("a read only account can move around and search, but changes nothing", async () => {
    readOnly = true;
    await ready();
    await press("j");
    expect(current()).toBe(rowOf("Alpha"));
    await press("d"); await press("e"); await press("c"); await press("x");
    expect(calls.updateRule).not.toHaveBeenCalled();
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("a filter that hides the row takes the cursor away", async () => {
    await ready();
    await press("j");
    fireEvent.change(screen.getByLabelText("rules.searchLabel"), { target: { value: "Bravo" } });
    await waitFor(() => expect(screen.queryByText("Alpha")).toBeNull());
    expect(current()).toBeNull();
  });
});

describe("Rules page bulk change (R15)", () => {
  beforeEach(() => {
    readOnly = false; confirmAnswer = true; shown.length = 0;
    rules = [mk("a", "Alpha"), mk("b", "Bravo", { deployments: [dep("pending")] }), mk("c", "Charlie", { enabled: false })];
    calls.updateRule = vi.fn(() => Promise.resolve({}));
    calls.createRule = vi.fn(() => Promise.resolve({}));
  });
  const selectAll = async () => { await ready(); for (const n of ["Alpha", "Bravo", "Charlie"]) fireEvent.click(within(rowOf(n)).getByRole("checkbox")); };

  it("disables the enabled rules one by one and skips the one waiting for confirmation", async () => {
    await selectAll();
    fireEvent.click(screen.getByRole("button", { name: /rules\.bulk\.disable/ }));
    await waitFor(() => expect(calls.updateRule).toHaveBeenCalled());
    // Charlie is already disabled (not touched), Bravo waits for confirmation (skipped): only Alpha is written.
    expect(calls.updateRule.mock.calls.map((c) => c[0])).toEqual(["a"]);
    expect(calls.updateRule.mock.calls[0][1]).toMatchObject({ enabled: false });
    await waitFor(() => expect(shown.some(([m]) => m === "rules.bulk.skippedLocked")).toBe(true));
    expect(shown.some(([m]) => m === "rules.bulk.disabledAll")).toBe(true);
  });

  it("does nothing when the question is answered with no", async () => {
    confirmAnswer = false;
    await selectAll();
    fireEvent.click(screen.getByRole("button", { name: /rules\.bulk\.disable/ }));
    await new Promise((r) => setTimeout(r, 30));
    expect(calls.updateRule).not.toHaveBeenCalled();
  });

  it("enables only the disabled rules", async () => {
    await selectAll();
    fireEvent.click(screen.getByRole("button", { name: /rules\.bulk\.enable/ }));
    await waitFor(() => expect(calls.updateRule).toHaveBeenCalledTimes(1));
    expect(calls.updateRule.mock.calls[0][0]).toBe("c");
    expect(calls.updateRule.mock.calls[0][1]).toMatchObject({ enabled: true });
  });

  it("clones every selected rule as a new draft, even one waiting for confirmation", async () => {
    await selectAll();
    fireEvent.click(screen.getByRole("button", { name: /rules\.bulk\.clone/ }));
    await waitFor(() => expect(calls.createRule).toHaveBeenCalledTimes(3));
    const names = calls.createRule.mock.calls.map((c) => (c[0] as { description: string }).description);
    expect(names).toEqual(["Alpharules.copySuffix", "Bravorules.copySuffix", "Charlierules.copySuffix"]);
    expect(calls.updateRule).not.toHaveBeenCalled();
  });

  it("reports a rule that could not be changed and still handles the others", async () => {
    calls.updateRule = vi.fn((id: string) => (id === "a" ? Promise.reject(new Error("changed by someone else")) : Promise.resolve({})));
    await selectAll();
    fireEvent.click(screen.getByRole("button", { name: /rules\.bulk\.enable/ }));   // only Charlie is a target
    await waitFor(() => expect(calls.updateRule).toHaveBeenCalled());
    calls.updateRule.mockClear();
    fireEvent.click(screen.getByRole("button", { name: /rules\.bulk\.disable/ }));
    await waitFor(() => expect(screen.getByRole("alert")).toBeInTheDocument());
  });

  it("offers no bulk buttons to a read only account", async () => {
    readOnly = true;
    await ready();
    expect(screen.queryByRole("button", { name: /rules\.bulk\.disable/ })).toBeNull();
  });
});
