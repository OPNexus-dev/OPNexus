import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// RV18b B4: a cluster of which one firewall could not be read never says "all identical on all hosts".
const m = vi.hoisted(() => ({ listHosts: vi.fn(), getRuleOrder: vi.fn() }));
vi.mock("@/lib/api", async (importOriginal) => ({ ...(await importOriginal<typeof import("@/lib/api")>()), api: new Proxy({}, { get: (_t, name: string) => (...a: unknown[]) => (m as Record<string, (...x: unknown[]) => unknown>)[name]?.(...a) ?? Promise.resolve([]) }) }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams(), usePathname: () => "/" }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => true, useHolds: () => true, usePermissions: () => ({ loaded: true, known: true, permissions: new Set<string>(), readOnly: false }) }));
vi.mock("@/components/ui/PermissionLock", () => ({ useMissingPermission: () => null, PermissionLock: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => async () => true }));
vi.mock("@/components/ApprovalRequestDialog", () => ({
  useApproval: () => ({ requires: () => false, guard: async (run: () => Promise<unknown>) => ({ pending: false, value: await run() }) }),
}));
const lang = vi.hoisted(() => ({
  language: "en", locale: "en-GB", setLanguage: () => {},
  t: (key: string, params?: Record<string, string | number>) => (params ? `${key} ${Object.values(params).join("|")}` : key),
  ts: (s: string) => s,
  errorMessage: (e: unknown, fallback = "common.requestFailed") => (e as { code?: string } | null)?.code ?? fallback,
}));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));

import { LiveRulesDrift } from "@/components/LiveRulesDrift";

const hosts = [
  { id: "a", name: "fw-a", enabled: true, cluster_name: "ha" },
  { id: "b", name: "fw-b", enabled: true, cluster_name: "ha" },
];
beforeEach(() => { Object.values(m).forEach((fn) => fn.mockReset()); m.listHosts.mockResolvedValue(hosts); });

describe("live rules view, unread member (RV18b B4)", () => {
  it("says 'identical on the hosts that could be read' and names the firewall that did not answer", async () => {
    m.getRuleOrder.mockImplementation((id: string) => (id === "a" ? Promise.resolve({ host_id: "a", rows: [], open: [] }) : Promise.reject(new Error("502"))));
    render(<LiveRulesDrift />);
    expect(await screen.findByText("rules.order.hostFailed fw-b")).toBeInTheDocument();
    expect(screen.getByText(/drift\.allIdenticalPartial/)).toBeInTheDocument();
    expect(screen.queryByText(/drift\.allIdentical(?!Partial)/)).toBeNull();
  });

  it("keeps 'identical on all hosts' when every member answered", async () => {
    m.getRuleOrder.mockImplementation((id: string) => Promise.resolve({ host_id: id, rows: [], open: [] }));
    render(<LiveRulesDrift />);
    expect(await screen.findByText(/drift\.allIdentical(?!Partial)/)).toBeInTheDocument();
  });
});
