import { act, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// N6 (1.47 stale-state audit): the NAT panels also poll while a failed roll-out still has its take-back deadline armed (the server brings the firewall back later).
let deployments: { host_id: string; host_name: string; status: string; message: string | null; revert_deadline: string | null }[];
const listOneToOnes = vi.fn();
const rule = () => ({
  id: "o1", config_key: "b-1", description: "Mail server", interface: "wan", source_net: "198.51.100.30", destination_net: "any", external: "203.0.113.30",
  enabled: true, log: false, natreflection: "", nat_type: "binat", source_not: false, created_at: "c", updated_at: "u1", target_host_ids: ["h1"], target_group_ids: [],
  policy_hierarchy_group_id: null, effective_host_ids: ["h1"], workflow_state: "synced",
  workflow_counts: { targets: 1, active_targets: 1, changes: 0, pending: 0, errors: 0, retained: 0 }, deployments,
});

vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams("") }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: ["hosts.read", "policy.read", "policy.write", "policy.deploy"], read_only: false }),
    listOneToOnes: () => { listOneToOnes(); return Promise.resolve([rule()]); },
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw1", status: "online", enabled: true }]),
    listGroups: () => Promise.resolve([]),
    listPolicyHierarchyGroups: () => Promise.resolve([]),
    getInterfaceRoles: () => Promise.resolve({ roles: [] }),
    getHostInterfaces: () => Promise.resolve([{ name: "wan", label: "WAN" }]),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import { deploymentStillOpen } from "@/lib/deployOutcome";
import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";
import { setViewport } from "@/test/viewport";
import OneToOnePanel from "@/components/OneToOnePanel";

beforeEach(() => { forgetPermissions(); resetApprovalStore(); setViewport(1440); listOneToOnes.mockClear(); vi.useFakeTimers({ shouldAdvanceTime: true }); });
afterEach(() => { vi.useRealTimers(); });

async function callsAfterFiveSeconds() {
  render(<OneToOnePanel />);
  await screen.findByText("Mail server");
  const before = listOneToOnes.mock.calls.length;
  await act(async () => { await vi.advanceTimersByTimeAsync(5200); });
  return listOneToOnes.mock.calls.length - before;
}

describe("NAT panels keep reading while a roll-out is still open", () => {
  it("an error row whose take-back deadline is armed is read again", async () => {
    deployments = [{ host_id: "h1", host_name: "fw1", status: "error", message: "x", revert_deadline: "2099-01-01T00:00:00Z" }];
    expect(await callsAfterFiveSeconds()).toBeGreaterThan(0);
  });
  it("a finished error row without a deadline is left alone", async () => {
    deployments = [{ host_id: "h1", host_name: "fw1", status: "error", message: "x", revert_deadline: null }];
    expect(await callsAfterFiveSeconds()).toBe(0);
  });
  it("the helper: pending, or error with a deadline", () => {
    expect(deploymentStillOpen({ status: "pending" })).toBe(true);
    expect(deploymentStillOpen({ status: "error", revert_deadline: "d" })).toBe(true);
    expect(deploymentStillOpen({ status: "error", revert_deadline: null })).toBe(false);
    expect(deploymentStillOpen({ status: "success", revert_deadline: "d" })).toBe(false);
  });
});
