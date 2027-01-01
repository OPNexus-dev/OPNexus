import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// R22-4, "off": with the rule lifecycle switched off (the default) the rules page looks exactly like it did before the lifecycle existed:
// no tab, no chip, no badge, no row action, no editor section. The snapshots in __snapshots__ were taken from the tree BEFORE the lifecycle
// code went in and must not change. The server answers `lifecycle: null` on every rule and `rule_lifecycle_enabled: false` in the settings.

const dep = (status: string) => ({ host_id: "h1", host_name: "fw1", status, revert_deadline: null, message: null });
const mk = (id: string, name: string, over: Record<string, unknown> = {}) => ({
  id, description: name, interface: "lan", direction: "in", ipprotocol: "inet", protocol: "tcp", action: "pass", source_net: "any", source_port: null,
  destination_net: "10.0.0.0/8", destination_port: "443", enabled: true, log: false, placement: "end", created_at: "c", updated_at: `u-${id}`,
  target_host_ids: ["h1"], target_group_ids: [], workflow_state: "synced", lifecycle: null,
  workflow_counts: { targets: 1, active_targets: 1, changes: 0, pending: 0, errors: 0, retained: 0 }, effective_host_ids: ["h1"], deployments: [], ...over,
});
const rules = [mk("a", "Alpha"), mk("b", "Bravo", { enabled: false }), mk("c", "Charlie", { workflow_state: "pending", deployments: [dep("pending")] }), mk("d", "Delta", { deployments: [dep("success")] })];

vi.mock("next/navigation", () => ({ usePathname: () => "/rules", useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams() }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "admin", permissions: ["policy.read", "policy.write", "policy.deploy", "policy.recertify", "hosts.read"], read_only: false }),
    listRules: () => Promise.resolve(rules),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw1", status: "online", enabled: true }]),
    listGroups: () => Promise.resolve([]),
    ruleUsage: () => Promise.resolve([]),
    getInterfaceRoles: () => Promise.resolve({ roles: [] }),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false, rule_lifecycle_enabled: false, rule_review_interval_days: 365, rule_review_warn_days: 14, rule_expiry_warn_days: 7 }),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
  };
  const api = new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) });
  return { ...actual, api };
});

import { forgetPermissions } from "@/lib/usePermissions";
import { setViewport } from "@/test/viewport";
import RulesPage from "../page";

// React's generated ids (useId) depend on how many components were rendered before; they say nothing about what the page looks like.
async function snapshotOf(): Promise<string> {
  await act(async () => { await new Promise((r) => setTimeout(r, 80)); });
  return document.body.innerHTML.replace(/ (id|for|aria-labelledby|aria-describedby|aria-controls)="[^"]*"/g, "");
}

beforeEach(() => { forgetPermissions(); document.body.replaceChildren(); });

// Snapshots re-recorded in 1.48 (IA5): the row of tabs became a row of links, one address per page; everything below the head is byte for byte as before.
describe("rule lifecycle off: the rules page is unchanged", () => {
  it("table on a desktop (tabs, filter bar, chips, row, badges)", async () => {
    setViewport(1440);
    render(<RulesPage />);
    await screen.findByText("Alpha");
    expect(await snapshotOf()).toMatchSnapshot();
  });

  it("cards on a phone", async () => {
    setViewport(390, { coarse: true });
    render(<RulesPage />);
    await screen.findByText("Alpha");
    expect(await snapshotOf()).toMatchSnapshot();
  });

  it("the editor of a new rule", async () => {
    setViewport(1440);
    render(<RulesPage />);
    await screen.findByText("Alpha");
    fireEvent.click(screen.getAllByRole("button", { name: /^rules\.new$/ })[0]);
    await screen.findByRole("button", { name: /rules\.saveDraft/ });
    expect(await snapshotOf()).toMatchSnapshot();
  });

  it("the editor of an existing rule", async () => {
    setViewport(1440);
    render(<RulesPage />);
    await screen.findByText("Alpha");
    const row = screen.getByText("Alpha").closest("[data-row-id]") as HTMLElement;
    fireEvent.click(row.querySelector('button[aria-label="rules.edit"]') as HTMLElement);
    await screen.findByRole("button", { name: /rules\.saveDraft/ });
    expect(await snapshotOf()).toMatchSnapshot();
  });

  it("the row menu has no lifecycle entries, the bulk bar no recertify button", async () => {
    setViewport(1440);
    render(<RulesPage />);
    await screen.findByText("Alpha");
    const row = screen.getByText("Alpha").closest("[data-row-id]") as HTMLElement;
    fireEvent.click(row.querySelector('button[aria-haspopup="menu"]') as HTMLElement);
    await waitFor(() => expect(screen.getAllByRole("menuitem").length).toBeGreaterThan(0));
    expect(screen.queryByRole("menuitem", { name: /ruleLifecycle/ })).toBeNull();
    expect(screen.queryByRole("link", { name: /ruleLifecycle/ })).toBeNull();
    expect(document.body.innerHTML).not.toMatch(/ruleLifecycle/);
  });
});
