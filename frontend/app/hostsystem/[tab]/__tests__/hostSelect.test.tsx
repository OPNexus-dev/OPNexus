import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { englishLanguage } from "@/test/language";

// U-T2 F7: the firewall of the Tunables / Cron / Syslog / Snapshots pages is chosen on purpose. Several firewalls and none remembered: nothing is preselected.
const listHosts = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({ ...(await importOriginal<typeof import("@/lib/api")>()), api: { listHosts: (...a: unknown[]) => listHosts(...a), me: () => Promise.resolve({ authenticated: true, role: "admin", permissions: [], read_only: false }) } }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => englishLanguage() }));
vi.mock("next/navigation", () => ({ useParams: () => ({ tab: "tunables" }), usePathname: () => "/hostsystem/tunables", useRouter: () => ({ push: vi.fn(), replace: vi.fn() }), useSearchParams: () => new URLSearchParams() }));
vi.mock("@/components/NetworkObjectSection", () => ({ NetworkObjectSection: ({ hostId }: { hostId: string }) => <div data-testid="section" data-host={hostId} /> }));
vi.mock("@/components/ui/WriteLock", () => ({ WriteLock: ({ children }: { children: React.ReactNode }) => <>{children}</>, WriteLockNote: () => null }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false }));
vi.mock("@/components/HostDiagnostics", () => ({ HostDiagnostics: () => null }));
vi.mock("@/components/NetworkChangeModal", () => ({ NetworkChangeModal: () => null }));

import HostSystemPage from "../page";

const host = (id: string, name: string) => ({ id, name });
beforeEach(() => { listHosts.mockReset(); sessionStorage.clear(); });

describe("the firewall select of the host system pages", () => {
  it("starts empty with several firewalls: it says to choose one and shows no firewall's data", async () => {
    listHosts.mockResolvedValue([host("a", "fw-a"), host("b", "fw-b")]);
    render(<HostSystemPage />);
    expect(await screen.findByTestId("hostsystem-choose-host")).toBeInTheDocument();
    const select = screen.getByRole("combobox") as HTMLSelectElement;
    expect(select.value).toBe("");
    expect(screen.queryByTestId("section")).toBeNull();
    fireEvent.change(select, { target: { value: "b" } });
    await waitFor(() => expect(screen.getByTestId("section").getAttribute("data-host")).toBe("b"));
    expect(screen.queryByTestId("hostsystem-choose-host")).toBeNull();
    expect(screen.queryByRole("option", { name: "Choose a firewall" })).toBeNull();
  });

  it("keeps the firewall the person chose before (it is remembered for the session)", async () => {
    sessionStorage.setItem("opnexus-network-host", "b");
    listHosts.mockResolvedValue([host("a", "fw-a"), host("b", "fw-b")]);
    render(<HostSystemPage />);
    await waitFor(() => expect(screen.getByTestId("section").getAttribute("data-host")).toBe("b"));
  });

  it("takes the only firewall there is", async () => {
    listHosts.mockResolvedValue([host("a", "fw-a")]);
    render(<HostSystemPage />);
    await waitFor(() => expect(screen.getByTestId("section").getAttribute("data-host")).toBe("a"));
  });
});
