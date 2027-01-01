import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

const dep = (status: string) => ({ host_id: "h1", host_name: "fw1", status, revert_deadline: null, message: null });
const mk = (id: string, name: string, over: Record<string, unknown> = {}) => ({
  id, description: name, interface: "lan", direction: "in", ipprotocol: "inet", protocol: "tcp", action: "pass", source_net: "any", source_port: null,
  destination_net: "10.0.0.0/8", destination_port: "443", enabled: true, log: false, placement: "end", created_at: "c", updated_at: `u-${id}`,
  target_host_ids: ["h1"], target_group_ids: [], workflow_state: "synced",
  workflow_counts: { targets: 1, active_targets: 1, changes: 0, pending: 0, errors: 0, retained: 0 }, effective_host_ids: ["h1"], deployments: [], ...over,
});
let rules: ReturnType<typeof mk>[];


let deleteGate: Promise<void> | null = null;
let deleteCalls = 0;
vi.mock("next/navigation", () => ({ usePathname: () => "/rules", useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams() }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => true, useHolds: () => true, usePermissions: () => ({ loaded: true, known: true, permissions: new Set<string>(), readOnly: false }), forgetPermissions: () => {} }));
const asked: string[] = [];
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => (text: string) => { asked.push(text); return Promise.resolve(true); } }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    listRules: () => Promise.resolve(rules),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw1", status: "online" }]),
    listGroups: () => Promise.resolve([]),
    getInterfaceRoles: () => Promise.resolve({ roles: [] }),
    ruleManagementCheck: () => Promise.resolve({ risk: "none", hosts: [] }),
    deleteRule: async () => { deleteCalls += 1; await deleteGate; rules = rules.filter((r) => r.id !== "a"); return {}; },
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import { setViewport } from "@/test/viewport";
import RulesPage from "../page";

// 1.47 re-test: after "Delete everywhere" the row stayed for 7-8 s without any sign that something was happening.
describe("deleting a rule everywhere", () => {
  it("shows a Removing state while the firewalls are being changed, and drops it when the list is reloaded", async () => {
    let release!: () => void;
    deleteGate = new Promise<void>((r) => { release = r; }); deleteCalls = 0;
    rules = [mk("a", "Alpha", { deployments: [dep("success")] }), mk("b", "Bravo")];
    setViewport(1440);
    render(<RulesPage />);
    await screen.findByText("Alpha");
    expect(screen.queryByTestId("rules-removing")).toBeNull();
    const row = screen.getByText("Alpha").closest("[data-row-id]") as HTMLElement;
    const direct = within(row).queryByRole("button", { name: /rules\.delete/ });
    if (direct) fireEvent.click(direct);
    else { fireEvent.click(within(row).getByRole("button", { name: "common.moreActions" })); fireEvent.click(await screen.findByRole("menuitem", { name: /rules\.delete/ })); }
    fireEvent.click(await screen.findByRole("radio", { name: /rules\.deleteDialog\.everywhere/ }));
    fireEvent.click(screen.getByRole("button", { name: "rules.deleteDialog.goEverywhere" }));
    const busy = await screen.findByTestId("rules-removing");
    expect(busy).toHaveTextContent("rules.removing");
    expect(busy).toHaveAttribute("role", "status");
    release();
    await waitFor(() => expect(screen.queryByTestId("rules-removing")).toBeNull());
    await waitFor(() => expect(screen.queryByText("Alpha")).toBeNull());
    expect(deleteCalls).toBe(1);
  });
});

// RV15a N5: while the delete runs, the row's Delete is off: a second DELETE answered 404 and "Delete failed" after the success.
describe("a delete that is running cannot be started again", () => {
  it("the second click on Delete (card or menu) opens no dialog and sends nothing", async () => {
    let release!: () => void;
    deleteGate = new Promise<void>((r) => { release = r; }); deleteCalls = 0;
    rules = [mk("a", "Alpha", { deployments: [dep("success")] }), mk("b", "Bravo")];
    setViewport(1440);
    render(<RulesPage />);
    await screen.findByText("Alpha");
    const row = () => screen.getByText("Alpha").closest("[data-row-id]") as HTMLElement;
    const clickDelete = async () => {
      const direct = within(row()).queryByRole("button", { name: /rules\.delete/ });
      if (direct) fireEvent.click(direct);
      else { fireEvent.click(within(row()).getByRole("button", { name: "common.moreActions" })); fireEvent.click(await screen.findByRole("menuitem", { name: /rules\.delete/ })); }
    };
    await clickDelete();
    fireEvent.click(await screen.findByRole("radio", { name: /rules\.deleteDialog\.everywhere/ }));
    fireEvent.click(screen.getByRole("button", { name: "rules.deleteDialog.goEverywhere" }));
    await screen.findByTestId("rules-removing");
    await clickDelete();
    expect(screen.queryByRole("radio", { name: /rules\.deleteDialog\.everywhere/ })).toBeNull();
    expect(deleteCalls).toBe(1);
    release();
    await waitFor(() => expect(screen.queryByTestId("rules-removing")).toBeNull());
    expect(deleteCalls).toBe(1);
  });
});

// RV18a U2: a draft that never reached a firewall says so in the question and shows no "Removing from the firewalls" line.
describe("deleting a draft that was never rolled out", () => {
  it("asks the draft question, not the one about target hosts, and shows no Removing state", async () => {
    let release!: () => void;
    deleteGate = new Promise<void>((r) => { release = r; }); deleteCalls = 0; asked.length = 0;
    rules = [mk("a", "Alpha"), mk("b", "Bravo")];
    setViewport(1440);
    render(<RulesPage />);
    await screen.findByText("Alpha");
    const row = screen.getByText("Alpha").closest("[data-row-id]") as HTMLElement;
    const direct = within(row).queryByRole("button", { name: /rules\.delete/ });
    if (direct) fireEvent.click(direct);
    else { fireEvent.click(within(row).getByRole("button", { name: "common.moreActions" })); fireEvent.click(await screen.findByRole("menuitem", { name: /rules\.delete/ })); }
    await waitFor(() => expect(deleteCalls).toBe(1));
    expect(asked).toEqual(["rules.deleteConfirmDraft"]);
    expect(screen.queryByTestId("rules-removing")).toBeNull();
    release();
    await waitFor(() => expect(screen.queryByText("Alpha")).toBeNull());
  });
});
