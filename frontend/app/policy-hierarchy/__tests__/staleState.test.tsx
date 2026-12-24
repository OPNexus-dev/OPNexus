import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { forgetPermissions } from "@/lib/usePermissions";
import { setViewport } from "@/test/viewport";

// RV15b M1: the policy hierarchy page re-reads while a rollout waits for its confirmation and counts the window down, the "re-establish order" button
// cannot start a second live request while the read-only check is still running, and a failed reorder keeps its error (and drops the old "saved" note).
const mocks = vi.hoisted(() => ({
  listRules: vi.fn(), reassertCheck: vi.fn(), reassert: vi.fn(), reorder: vi.fn(),
}));
vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams("group=g1") }));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: vi.fn() }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const group = { id: "g1", name: "Branches", description: "", parent_id: null, created_at: "", host_ids: [] };
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "admin", permissions: ["policy.write", "policy.deploy"] }),
    listPolicyHierarchyGroups: () => Promise.resolve([group]),
    listPolicyHierarchyRules: (...a: unknown[]) => mocks.listRules(...a),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw-a", status: "online" }]),
    getInterfaceRoles: () => Promise.resolve({ roles: [] }),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    hierarchyReassertCheck: (...a: unknown[]) => mocks.reassertCheck(...a),
    reassertHierarchyOrdering: (...a: unknown[]) => mocks.reassert(...a),
    reorderPolicyHierarchyRules: (...a: unknown[]) => mocks.reorder(...a),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import { ApprovalProvider } from "@/components/ApprovalRequestDialog";
import { resetApprovalStore } from "@/lib/approval";
import PolicyHierarchyPage from "../page";

const rule = (id: string, status: string, deadline: string | null = null) => ({
  id, hierarchy_group_id: "g1", rulebase: "pre", sequence: id === "r1" ? 1 : 2, description: `rule ${id}`, interface: "lan", direction: "in", ipprotocol: "inet", protocol: "tcp", action: "pass",
  source_net: "any", destination_net: "any", source_port: "", destination_port: "", effective_host_ids: ["h1"], workflow_state: "synced",
  deployments: status ? [{ host_id: "h1", host_name: "fw-a", status, revert_deadline: deadline, message: null }] : [],
});
const mountPage = () => render(<ApprovalProvider><PolicyHierarchyPage /></ApprovalProvider>);
const flush = async () => { await act(async () => { await Promise.resolve(); await Promise.resolve(); }); };

beforeEach(() => {
  forgetPermissions(); resetApprovalStore(); setViewport(1440);
  Object.values(mocks).forEach((m) => m.mockReset());
});
afterEach(() => vi.useRealTimers());

describe("policy hierarchy page: stale state (RV15b M1)", () => {
  it("reads again every 5 s while a rollout is pending, shows the window, and stops when it is reverted", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    mocks.listRules
      .mockResolvedValueOnce([rule("r1", "pending", new Date(Date.now() + 120_000).toISOString())])
      .mockResolvedValue([rule("r1", "reverted")]);
    mountPage();
    expect(await screen.findByText(/rules\.expiresIn/)).toBeInTheDocument();
    expect(mocks.listRules).toHaveBeenCalledTimes(1);
    await act(async () => { await vi.advanceTimersByTimeAsync(5100); });
    await waitFor(() => expect(mocks.listRules).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.queryByText(/rules\.expiresIn/)).toBeNull());
    expect(screen.getByText(/fw-a: reverted/)).toBeInTheDocument();
    await act(async () => { await vi.advanceTimersByTimeAsync(20_000); });
    expect(mocks.listRules).toHaveBeenCalledTimes(2);   // nothing pending any more: no further reads
  });

  it("does not poll when nothing is pending", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    mocks.listRules.mockResolvedValue([rule("r1", "success")]);
    mountPage();
    await screen.findByText("rule r1");
    await act(async () => { await vi.advanceTimersByTimeAsync(16_000); });
    expect(mocks.listRules).toHaveBeenCalledTimes(1);
  });

  it("sends the re-establish request once even when the button is clicked twice during the check", async () => {
    mocks.listRules.mockResolvedValue([rule("r1", "")]);
    let release: (v: unknown) => void = () => {};
    mocks.reassertCheck.mockReturnValue(new Promise((r) => { release = r; }));
    mocks.reassert.mockResolvedValue({});
    mountPage();
    const button = await screen.findByRole("button", { name: /ph\.reassert/ });
    fireEvent.click(button);
    fireEvent.click(button);
    await flush();
    expect(mocks.reassertCheck).toHaveBeenCalledTimes(1);
    release({ risk: "none", hosts: [] });
    await waitFor(() => expect(mocks.reassert).toHaveBeenCalledTimes(1));
    await flush();
    expect(mocks.reassertCheck).toHaveBeenCalledTimes(1);
  });

  it("keeps the error of a refused reorder visible and drops the note of an earlier save", async () => {
    mocks.listRules.mockResolvedValue([rule("r1", ""), rule("r2", "")]);
    mocks.reorder.mockResolvedValueOnce({}).mockRejectedValueOnce(new Error("conflict"));
    mountPage();
    await screen.findByText("rule r2");
    const rows = () => screen.getAllByText(/^rule r/).map((n) => n.closest("[draggable]") as HTMLElement);
    const drag = (from: number, to: number) => {
      const r = rows();
      const dt = { effectAllowed: "", dropEffect: "", setData: () => {} };
      fireEvent.dragStart(r[from], { dataTransfer: dt });
      fireEvent.drop(r[to], { dataTransfer: dt });
    };
    drag(0, 1);
    expect(await screen.findByText("ph.orderSaved")).toBeInTheDocument();
    drag(0, 1);
    await waitFor(() => expect(mocks.reorder).toHaveBeenCalledTimes(2));
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    await flush();
    expect(screen.queryByText("ph.orderSaved")).toBeNull();
    expect(screen.getByRole("alert")).toBeInTheDocument();
  });
});
