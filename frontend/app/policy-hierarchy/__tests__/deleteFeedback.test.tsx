import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";

// RV19 F-P3: the trash button of a rule row has a name, and deleting a rule or a group says so with a toast.
const m = vi.hoisted(() => ({
  listPolicyHierarchyGroups: vi.fn(), listPolicyHierarchyRules: vi.fn(), listHosts: vi.fn(), deletePolicyHierarchyRule: vi.fn(), deletePolicyHierarchyGroup: vi.fn(),
  hierarchyRuleManagementCheck: vi.fn(), me: vi.fn(), listInterfaceRoles: vi.fn(),
}));
const shown = vi.hoisted(() => [] as [string, string?][]);
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("next/link", () => ({ default: ({ href, children }: { href: string; children: React.ReactNode }) => <a href={href}>{children}</a> }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn(), replace: vi.fn() }), useSearchParams: () => new URLSearchParams("group=g1"), usePathname: () => "/policy-hierarchy" }));
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({ t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key), ts: (s: string) => s, locale: "en-GB", language: "en", errorMessage: () => "err" }),
}));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: (message: string, tone?: string) => shown.push([message, tone]) }) }));
vi.mock("@/components/ApprovalRequestDialog", () => ({
  ApprovalBadge: () => null,
  useApproval: () => ({ guard: async (run: () => Promise<unknown>) => ({ pending: false, value: await run() }), requires: () => false }),
}));
vi.mock("@/lib/managementAck", () => ({
  confirmWithFinding: async () => ({ proceed: true, acknowledged: false }),
  riskyHosts: async () => null,
  withManagementAck: async (run: (ack: boolean) => Promise<unknown>) => ({ declined: false, value: await run(false) }),
}));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnlyFor: () => false, useReadOnly: () => false }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => true, useHolds: () => true, usePermissions: () => ({ loaded: true, permissions: new Set<string>(), readOnly: false }) }));
vi.mock("@/lib/useInterfaceRoleOptions", () => ({ useInterfaceRoleOptions: () => [] }));
vi.mock("@/components/PolicyHierarchyRuleReview", () => ({ PolicyHierarchyRuleReview: () => null }));

import Page from "../page";

const group = { id: "g1", name: "Branches", description: "", parent_id: null, created_at: "2026-12-01T00:00:00Z", host_ids: [] };
const rule = { id: "r1", hierarchy_group_id: "g1", rulebase: "pre", description: "block-lab", interface: "lan", direction: "in", ipprotocol: "inet", protocol: "any", action: "block",
  source_net: "198.51.100.7", source_port: null, destination_net: "203.0.113.7", destination_port: null, enabled: true, sequence: 1, created_at: "2026-12-01T00:00:00Z", updated_at: "2026-12-01T00:00:00Z",
  effective_host_ids: [], workflow_state: "draft", workflow_counts: {}, deployments: [] };

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  shown.length = 0;
  m.listPolicyHierarchyGroups.mockResolvedValue([group]);
  m.listPolicyHierarchyRules.mockResolvedValue([rule]);
  m.listHosts.mockResolvedValue([]);
  m.deletePolicyHierarchyRule.mockResolvedValue({});
  m.deletePolicyHierarchyGroup.mockResolvedValue({});
  setViewport(1440);
});

describe("policy hierarchy: deleting", () => {
  it("the trash button of a rule has a name that says which rule, and the delete says 'deleted'", async () => {
    render(<Page />);
    const trash = await screen.findByRole("button", { name: /ph.deleteRule.*block-lab/ });
    expect(trash).toHaveAttribute("title");
    fireEvent.click(trash);
    await waitFor(() => expect(m.deletePolicyHierarchyRule).toHaveBeenCalled());
    await waitFor(() => expect(shown.some(([text, tone]) => text.startsWith("ph.ruleDeleted") && text.includes("block-lab") && tone === "success")).toBe(true));
  });
  it("deleting a group says so as well", async () => {
    render(<Page />);
    await screen.findByRole("button", { name: /ph.deleteRule/ });
    fireEvent.click(screen.getByRole("button", { name: "rules.delete" }));
    await waitFor(() => expect(m.deletePolicyHierarchyGroup).toHaveBeenCalledWith("g1"));
    await waitFor(() => expect(shown.some(([text]) => text.startsWith("ph.groupDeleted") && text.includes("Branches"))).toBe(true));
  });
  it("a refused delete shows no toast", async () => {
    m.deletePolicyHierarchyRule.mockRejectedValue(new Error("no"));
    render(<Page />);
    fireEvent.click(await screen.findByRole("button", { name: /ph.deleteRule/ }));
    await waitFor(() => expect(m.deletePolicyHierarchyRule).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 30));
    expect(shown.filter(([t]) => t.startsWith("ph.ruleDeleted"))).toEqual([]);
  });
});
