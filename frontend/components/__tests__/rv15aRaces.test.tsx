import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// RV15a M12: an answer that was asked for the firewall (or network, or list) chosen BEFORE must not land under the choice made now. Two deferred promises per case:
// choose A, then B, answer B first and A last; B's data is what stays on screen.
const m = vi.hoisted(() => ({ listUnmanagedRules: vi.fn(), listUnmanagedObjects: vi.fn(), getKnownNetworks: vi.fn(), getFreeAddressesInNetwork: vi.fn(), fwAccountApiKeys: vi.fn(), me: vi.fn(), getAddressConflicts: vi.fn() }));
vi.mock("@/lib/api", async (importOriginal) => ({ ...(await importOriginal<typeof import("@/lib/api")>()), api: new Proxy({}, { get: (_t, name: string) => (...a: unknown[]) => (m as Record<string, (...x: unknown[]) => unknown>)[name]?.(...a) ?? Promise.resolve([]) }) }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams(), usePathname: () => "/" }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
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

import { AdoptRulesModal } from "@/components/AdoptRulesModal";
import { AdoptObjectsModal } from "@/components/AdoptObjectsModal";
import { AccountApiKeysPanel } from "@/components/accounts/AccountApiKeysPanel";
import AddressesPage from "@/app/addresses/page";
import type { Host } from "@/lib/api";
import { forgetPermissions } from "@/lib/usePermissions";

const hosts = [{ id: "ha", name: "fw-a", enabled: true }, { id: "hb", name: "fw-b", enabled: true }] as unknown as Host[];
function deferred<T>() { let resolve!: (v: T) => void; const promise = new Promise<T>((r) => { resolve = r; }); return { promise, resolve }; }
const rule = (uuid: string, description: string) => ({
  uuid, description, interface: "lan", interface_label: "LAN", interface_roles: [], direction: "in", action: "pass", protocol: "TCP", source_net: "any", source_port: "",
  destination_net: "any", destination_port: "22", enabled: true, log: false, adoptable: true, reasons: [], kept: [], matches: [], similar: [], linkable: false,
});

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  forgetPermissions();
  m.me.mockResolvedValue({ authenticated: true, role: "admin", permissions: ["hosts.read", "hosts.leases", "accounts.deploy", "policy.read", "policy.write"], read_only: false });
  m.getAddressConflicts.mockResolvedValue({ conflicts: [], personal_data_included: false, sources: [] });
});

describe("RV15a M12: choosing another firewall while the list of the first one is still on its way", () => {
  it("adopt rules: the list of the firewall chosen last stays, 'Adopt' can never send the rule of fw-a to fw-b", async () => {
    const a = deferred<unknown[]>(); const b = deferred<unknown[]>();
    m.listUnmanagedRules.mockImplementation((id: string) => (id === "ha" ? a.promise : b.promise));
    render(<AdoptRulesModal hosts={hosts} onClose={() => {}} onAdopted={() => {}} />);
    await waitFor(() => expect(m.listUnmanagedRules).toHaveBeenCalledWith("ha"));
    fireEvent.change(screen.getAllByRole("combobox")[0], { target: { value: "hb" } });
    await waitFor(() => expect(m.listUnmanagedRules).toHaveBeenCalledWith("hb"));
    await act(async () => { b.resolve([rule("ub", "Rule of B")]); });
    await act(async () => { a.resolve([rule("ua", "Rule of A")]); });
    expect(await screen.findByText("Rule of B")).toBeInTheDocument();
    expect(screen.queryByText("Rule of A")).toBeNull();
  });

  it("adopt objects: the same", async () => {
    const a = deferred<unknown[]>(); const b = deferred<unknown[]>();
    const obj = (id: string, name: string) => ({ uuid: id, title: name, enabled: true, adoptable: true, bulk_adoptable: true, reasons: [], reason_details: {}, kept: [], interface_roles: [], linkable: false, matches: [], similar: [], info: { type: "host", entries: 1, content: "", description: "", categories: "" } });
    m.listUnmanagedObjects.mockImplementation((_kind: string, id: string) => (id === "ha" ? a.promise : b.promise));
    render(<AdoptObjectsModal kind="aliases" hosts={hosts} onClose={() => {}} onAdopted={() => {}} />);
    await waitFor(() => expect(m.listUnmanagedObjects).toHaveBeenCalledWith("aliases", "ha"));
    fireEvent.change(screen.getAllByRole("combobox")[0], { target: { value: "hb" } });
    await waitFor(() => expect(m.listUnmanagedObjects).toHaveBeenCalledWith("aliases", "hb"));
    await act(async () => { b.resolve([obj("ub", "Object of B")]); });
    await act(async () => { a.resolve([obj("ua", "Object of A")]); });
    expect(await screen.findByText("Object of B")).toBeInTheDocument();
    expect(screen.queryByText("Object of A")).toBeNull();
  });
});

describe("RV15a M12: free addresses of another network", () => {
  it("the addresses of the network chosen last stay under it", async () => {
    const first = deferred<unknown>(); const second = deferred<unknown>();
    m.getKnownNetworks.mockResolvedValue({ networks: [{ network: "192.0.2.0/24", hosts: ["fw-a"] }, { network: "198.51.100.0/24", hosts: ["fw-b"] }] });
    m.getFreeAddressesInNetwork.mockImplementation((net: string) => (net === "192.0.2.0/24" ? first.promise : second.promise));
    render(<AddressesPage />);
    await waitFor(() => expect(m.getFreeAddressesInNetwork).toHaveBeenCalledWith("192.0.2.0/24", 10));
    fireEvent.change(await screen.findByTestId("addresses-free-network"), { target: { value: "198.51.100.0/24" } });
    await waitFor(() => expect(m.getFreeAddressesInNetwork).toHaveBeenCalledWith("198.51.100.0/24", 10));
    await act(async () => { second.resolve({ subnet: "198.51.100.0/24", addresses: ["198.51.100.7"], basis: "config_only", fetched_at: null }); });
    await act(async () => { first.resolve({ subnet: "192.0.2.0/24", addresses: ["192.0.2.9"], basis: "config_only", fetched_at: null }); });
    expect(await screen.findByText("198.51.100.7")).toBeInTheDocument();
    expect(screen.queryByText("192.0.2.9")).toBeNull();
  });
});

describe("RV15a M12: API keys of the firewall chosen before", () => {
  it("the list of the firewall chosen last stays", async () => {
    const a = deferred<unknown>(); const b = deferred<unknown>();
    m.fwAccountApiKeys.mockImplementation((_acc: string, host: string) => (host === "ha" ? a.promise : b.promise));
    const account = { id: "acc1", username: "svc", deployments: [{ host_id: "ha", host_name: "fw-a", status: "success" }, { host_id: "hb", host_name: "fw-b", status: "success" }] };
    render(<AccountApiKeysPanel account={account as never} onChanged={() => {}} />);
    await waitFor(() => expect(m.fwAccountApiKeys).toHaveBeenCalledWith("acc1", "ha"));
    fireEvent.change(screen.getAllByRole("combobox")[0], { target: { value: "hb" } });
    await waitFor(() => expect(m.fwAccountApiKeys).toHaveBeenCalledWith("acc1", "hb"));
    const key = (hint: string) => ({ ref: hint, key_hint: hint, created: null, descr: "" });
    await act(async () => { b.resolve({ readable: true, keys: [key("bbbbbb")] }); });
    await act(async () => { a.resolve({ readable: true, keys: [key("aaaaaa")] }); });
    expect(await screen.findByText(/bbbbbb/)).toBeInTheDocument();
    expect(screen.queryByText(/aaaaaa/)).toBeNull();
  });
});
