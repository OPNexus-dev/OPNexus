import { act, fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// Account take-over: another firewall chosen must never leave the previous firewall's rows clickable (a click would take over that name on the new one).
const api = vi.hoisted(() => ({ listHosts: vi.fn(), fwAccountsUnmanaged: vi.fn(), adoptFwObject: vi.fn(), adoptAllFwObjects: vi.fn() }));
vi.mock("@/lib/api", async (original) => ({ ...(await original<typeof import("@/lib/api")>()), api }));
vi.mock("next/navigation", () => ({ useSearchParams: () => new URLSearchParams() }));
vi.mock("@/components/accounts/AccountsHeader", () => ({ AccountsHeader: () => null }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => async () => true }));
vi.mock("@/components/ui/WriteLock", () => ({ WriteLockNote: () => null }));
vi.mock("@/components/ui/PermissionLock", () => ({ PermissionLock: ({ children }: { children: React.ReactNode }) => children, useMissingPermission: () => null }));
vi.mock("@/lib/usePermissions", () => ({ usePermitted: () => true }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnlyFor: () => false }));
vi.mock("@/components/LanguageProvider", () => {
  const lang = { t: (key: string) => key, errorMessage: (_e: unknown, key?: string) => key ?? "err" };
  return { useLanguage: () => lang };
});

import AdoptAccountsPage from "@/app/accounts/adopt/page";

const list = (name: string) => ({ groups: [], users: [{ name, adoptable: true, reasons: [], central_id: null, disabled: false, full_access: false, ssh_keys: 0 }] });

beforeEach(() => { Object.values(api).forEach((m) => m.mockReset()); });

describe("account take-over", () => {
  it("drops the old list at once when another firewall is chosen, and ignores its late answer", async () => {
    let late!: (value: unknown) => void;
    api.listHosts.mockResolvedValue([{ id: "h1", name: "fw-a", enabled: true }, { id: "h2", name: "fw-b", enabled: true }, { id: "h3", name: "fw-c", enabled: true }]);
    api.fwAccountsUnmanaged.mockImplementation((id: string) =>
      id === "h2" ? new Promise((resolve) => { late = resolve; }) : Promise.resolve(list(id === "h1" ? "anna" : "carl")));
    render(<AdoptAccountsPage />);
    await screen.findByRole("option", { name: "fw-c" });
    const select = screen.getByLabelText("accounts.adopt.host");
    fireEvent.change(select, { target: { value: "h1" } });
    await screen.findByText("anna");
    fireEvent.change(select, { target: { value: "h2" } });
    expect(screen.queryByText("anna")).toBeNull();
    fireEvent.change(select, { target: { value: "h3" } });
    await screen.findByText("carl");
    await act(async () => late(list("bert")));
    expect(screen.queryByText("bert")).toBeNull();
    expect(screen.getByText("carl")).toBeInTheDocument();
  });
});
