import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import { forgetPermissions } from "@/lib/usePermissions";
import { resetApprovalStore } from "@/lib/approval";

// RV15a N3, N4, N5, N8: an action that is running cannot be started again (a second click answered 404 and an error toast right after the success), and a result
// that is not confirmed is not announced as a success.
const m = vi.hoisted(() => ({
  listHosts: vi.fn(), deleteHost: vi.fn(), me: vi.fn(), notificationProblems: vi.fn(), notificationMutes: vi.fn(), deleteNotificationMute: vi.fn(),
  getInterfaceRoles: vi.fn(), approvalSummary: vi.fn(), listApprovals: vi.fn(), listOneToOnes: vi.fn(), deleteOneToOne: vi.fn(), previewKeaLeaseDelete: vi.fn(), executeKeaLeaseDelete: vi.fn(),
}));
const toasts = vi.hoisted(() => [] as [string, string | undefined][]);
const held = vi.hoisted(() => ({ missing: null as string | null }));
vi.mock("@/lib/api", async (importOriginal) => ({ ...(await importOriginal<typeof import("@/lib/api")>()), api: new Proxy({}, { get: (_t, name: string) => (...a: unknown[]) => (m as Record<string, (...x: unknown[]) => unknown>)[name]?.(...a) ?? Promise.resolve([]) }) }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams(""), usePathname: () => "/" }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: (message: string, tone?: string) => toasts.push([message, tone]) }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
vi.mock("@/components/ui/PermissionLock", () => ({ useMissingPermission: () => held.missing, PermissionLock: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
const lang = vi.hoisted(() => ({
  language: "en", locale: "en-GB", setLanguage: () => {},
  t: (key: string, params?: Record<string, string | number>) => (params ? `${key} ${Object.values(params).join("|")}` : key),
  ts: (s: string) => s,
  errorMessage: (e: unknown, fallback = "common.requestFailed") => (e as { code?: string } | null)?.code ?? fallback,
}));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));

import HostsPage from "@/app/hosts/page";
import { HostAlarms } from "@/components/HostAlarms";
import OneToOnePanel from "@/components/OneToOnePanel";
import { KeaLeaseForget } from "@/components/network/KeaLeaseForget";
import type { Host } from "@/lib/api";

function deferred<T>() { let resolve!: (v: T) => void; const promise = new Promise<T>((r) => { resolve = r; }); return { promise, resolve }; }

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  toasts.length = 0; setViewport(1440); held.missing = null; forgetPermissions();
  m.getInterfaceRoles.mockResolvedValue({ roles: [] });
  m.approvalSummary.mockResolvedValue({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 });
  m.listApprovals.mockResolvedValue([]);
  resetApprovalStore();
  m.me.mockResolvedValue({ authenticated: true, role: "admin", permissions: ["hosts.read", "hosts.write", "hosts.manage", "policy.read", "policy.write", "policy.deploy", "notifications.read", "notifications.ack"], read_only: false });
});

describe("N3: deleting a firewall", () => {
  it("a double click sends one delete", async () => {
    const gate = deferred<unknown>();
    m.listHosts.mockResolvedValue([{ id: "h1", name: "fw-a", base_url: "https://192.0.2.1", status: "online", enabled: true, verify_tls: true, policy_hierarchy_group_id: null }]);
    m.deleteHost.mockReturnValue(gate.promise);
    render(<HostsPage />);
    const row = (await screen.findAllByText("fw-a"))[0].closest("tr, li, [data-row-id]") as HTMLElement;
    const direct = within(row).queryByRole("button", { name: "hosts.delete" });
    if (direct) fireEvent.click(direct);
    else { fireEvent.click(within(row).getByRole("button", { name: "common.moreActions" })); fireEvent.click(await screen.findByRole("menuitem", { name: /hosts\.delete/ })); }
    const dialog = await screen.findByRole("dialog");
    fireEvent.change(within(dialog).getByRole("textbox"), { target: { value: "fw-a" } });
    const button = within(dialog).getByRole("button", { name: "hosts.delete" });
    fireEvent.click(button);
    fireEvent.click(button);
    expect(m.deleteHost).toHaveBeenCalledTimes(1);
    await act(async () => { gate.resolve({}); });
  });
});

describe("N4: lifting a mute", () => {
  it("a double click lifts once (no error toast after the success)", async () => {
    const gate = deferred<unknown>();
    m.notificationProblems.mockResolvedValue([]);
    m.notificationMutes.mockResolvedValue([{ id: "m1", host_id: "h1", until: "2099-01-01T00:00:00Z", problem_types: [], created_by: "admin", reason: "" }]);
    m.deleteNotificationMute.mockReturnValue(gate.promise);
    render(<HostAlarms host={{ id: "h1", name: "fw-a" } as unknown as Host} />);
    const lift = await screen.findByRole("button", { name: "alarms.lift" });
    fireEvent.click(lift);
    fireEvent.click(lift);
    expect(m.deleteNotificationMute).toHaveBeenCalledTimes(1);
    await act(async () => { gate.resolve(undefined); });
  });
});

describe("N5: NAT rule", () => {
  const rule = (deployments: unknown[]) => ({
    id: "o1", config_key: "b-1", description: "Mail server", interface: "wan", source_net: "198.51.100.30", destination_net: "any", external: "203.0.113.30",
    enabled: true, log: false, natreflection: "", nat_type: "binat", source_not: false, created_at: "c", updated_at: "u1", target_host_ids: ["h1"], target_group_ids: [],
    policy_hierarchy_group_id: null, effective_host_ids: ["h1"], workflow_state: "synced",
    workflow_counts: { targets: 1, active_targets: 1, changes: 0, pending: 0, errors: 0, retained: 0 }, deployments,
  });
  beforeEach(() => {
    m.listHosts.mockResolvedValue([{ id: "h1", name: "fw1", status: "online", enabled: true }]);
  });

  it("a double click on Delete sends one DELETE", async () => {
    const gate = deferred<unknown>();
    m.listOneToOnes.mockResolvedValue([rule([])]);
    m.deleteOneToOne.mockReturnValue(gate.promise);
    render(<OneToOnePanel />);
    const del = await screen.findByRole("button", { name: /rules\.delete/ });
    fireEvent.click(del);
    fireEvent.click(del);
    await waitFor(() => expect(m.deleteOneToOne).toHaveBeenCalledTimes(1));
    fireEvent.click(del);
    expect(m.deleteOneToOne).toHaveBeenCalledTimes(1);
    await act(async () => { gate.resolve({}); });
  });

  it("while a change waits for its confirmation 'Review and roll out' and 'Delete' are off and say why (the server answers 409 otherwise)", async () => {
    m.listOneToOnes.mockResolvedValue([rule([{ host_id: "h1", host_name: "fw1", status: "pending", message: null, revert_deadline: new Date(Date.now() + 60_000).toISOString() }])]);
    render(<OneToOnePanel />);
    expect(await screen.findByRole("button", { name: /rules\.reviewPush/ })).toBeDisabled();
    expect(screen.getByRole("button", { name: /rules\.delete/ })).toBeDisabled();
    expect(screen.getByTestId("nat-open-reason-o1")).toHaveTextContent("rules.openFirst");
  });

  it("H1: when the window has run out the Confirm button is gone and the card says so", async () => {
    m.listOneToOnes.mockResolvedValue([rule([{ host_id: "h1", host_name: "fw1", status: "pending", message: null, revert_deadline: new Date(Date.now() - 5_000).toISOString() }])]);
    render(<OneToOnePanel />);
    await screen.findByText("Mail server");
    expect(screen.queryByRole("button", { name: /rules\.confirm$/ })).toBeNull();
    expect(screen.getByText("rules.windowRanOut")).toBeInTheDocument();
  });
});

describe("N8: forgetting a lease", () => {
  const plan = () => ({
    token: "t".repeat(64), host_id: "h1", host_name: "fw-a", address: "192.0.2.10", interface: "LAN", subnet: "192.0.2.0/24", kind: "dynamic",
    risks: [{ code: "kea_lease_delete", params: {} }], warnings: [], blocks: [], requires_acknowledgement: true, can_execute: true,
  });
  async function run(result: Record<string, unknown>) {
    m.previewKeaLeaseDelete.mockResolvedValue(plan());
    m.executeKeaLeaseDelete.mockResolvedValue(result);
    render(<KeaLeaseForget hostId="h1" hostName="fw-a" address="192.0.2.10" onClose={() => {}} />);
    await screen.findByRole("button", { name: "leaseDelete.apply" });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("button", { name: "leaseDelete.apply" }));
    await screen.findByTestId("lease-forget-result");
  }
  it("a lease that is still there is not announced as forgotten (no success toast)", async () => {
    await run({ status: "unverified", address: "192.0.2.10", verified: false, mismatches: ["still_present"] });
    expect(toasts.some(([, tone]) => tone === "success")).toBe(false);
    expect(toasts).toContainEqual(["leaseDelete.notVerified", "info"]);
  });
  it("a verified deletion keeps the green toast", async () => {
    await run({ status: "applied", address: "192.0.2.10", verified: true, mismatches: [] });
    expect(toasts).toContainEqual(["leaseDelete.done", "success"]);
  });
});
