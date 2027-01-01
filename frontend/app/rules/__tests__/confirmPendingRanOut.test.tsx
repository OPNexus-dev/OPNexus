import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

// RV19 N2: "Confirm all pending" is not offered for a rule whose confirmation window has already run out (the server takes it back within seconds).
const dep = (status: string, deadline: string | null) => ({ host_id: "h1", host_name: "fw1", status, revert_deadline: deadline, message: null });
const mk = (id: string, name: string, deployments: unknown[]) => ({
  id, description: name, interface: "lan", direction: "in", ipprotocol: "inet", protocol: "tcp", action: "pass", source_net: "any", source_port: null,
  destination_net: "10.0.0.0/8", destination_port: "443", enabled: true, log: false, placement: "end", created_at: "c", updated_at: `u-${id}`,
  target_host_ids: ["h1"], target_group_ids: [], workflow_state: "synced",
  workflow_counts: { targets: 1, active_targets: 1, changes: 0, pending: 1, errors: 0, retained: 0 }, effective_host_ids: ["h1"], deployments,
});
let rules: ReturnType<typeof mk>[];

vi.mock("next/navigation", () => ({ usePathname: () => "/rules", useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams() }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => true, useHolds: () => true, usePermissions: () => ({ loaded: true, known: true, permissions: new Set<string>(), readOnly: false }), forgetPermissions: () => {} }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    listRules: () => Promise.resolve(rules),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw1", status: "online" }]),
    listGroups: () => Promise.resolve([]),
    getInterfaceRoles: () => Promise.resolve({ roles: [] }),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import { setViewport } from "@/test/viewport";
import RulesPage from "../page";

const soon = () => new Date(Date.now() + 60_000).toISOString();
const past = () => new Date(Date.now() - 5_000).toISOString();

describe("Confirm all pending", () => {
  it("is offered for a rule whose window is still running", async () => {
    rules = [mk("a", "Alpha", [dep("pending", soon())])];
    setViewport(1440);
    render(<RulesPage />);
    await screen.findByText("Alpha");
    expect(await screen.findByRole("button", { name: /rules\.bulk\.confirmPending/ })).toBeInTheDocument();
  });
  it("is not offered when every pending window has run out", async () => {
    rules = [mk("a", "Alpha", [dep("pending", past())])];
    setViewport(1440);
    render(<RulesPage />);
    await screen.findByText("Alpha");
    expect(screen.queryByRole("button", { name: /rules\.bulk\.confirmPending/ })).toBeNull();
  });
});
