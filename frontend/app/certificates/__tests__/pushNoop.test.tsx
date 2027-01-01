import { configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// RV30 (audit 6): Push is off when the firewall holds exactly the certificate; a push that finds nothing to change says so instead of "rolled out".
configure({ asyncUtilTimeout: 5000 });

const mocks = vi.hoisted(() => ({ toast: vi.fn(), push: vi.fn(), certs: [] as Record<string, unknown>[] }));
vi.mock("next/navigation", () => ({ usePathname: () => "/certificates/trust", useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams("cert=c1") }));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: (...a: unknown[]) => mocks.toast(...a) }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "admin", permissions: [] }),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw1", status: "online" }]),
    getHostCertificates: () => Promise.resolve([]),
    listManagedCertificates: () => Promise.resolve(mocks.certs),
    listAcmeAccounts: () => Promise.resolve([]),
    listAcmeCertificateRequests: () => Promise.resolve([]),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    pushManagedCertificate: (...a: unknown[]) => mocks.push(...a),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import CertificatesPage from "../page";
import { ApprovalProvider } from "@/components/ApprovalRequestDialog";
import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";
import { setViewport } from "@/test/viewport";

const cert = (over: Record<string, unknown>) => ({ id: "c1", host_id: "h1", description: "Web cert", action: "import", commonname: "fw1", status: "success", message: null, ...over });

beforeEach(() => { forgetPermissions(); resetApprovalStore(); setViewport(1440); mocks.toast.mockReset(); mocks.push.mockReset(); });

describe("certificates: nothing to roll out", () => {
  it("Push is disabled while the firewall already holds exactly this certificate", async () => {
    mocks.certs = [cert({ in_sync: true })];
    render(<ApprovalProvider><CertificatesPage /></ApprovalProvider>);
    await screen.findByRole("button", { name: /certs\.push/ });
    await new Promise((r) => setTimeout(r, 100));      // after the permissions are read: disabled because of the state, not because the page is still loading
    expect(screen.getByRole("button", { name: /certs\.push/ })).toHaveAttribute("disabled");
    expect(screen.getByRole("button", { name: /certs\.push/ })).toHaveAttribute("title", "certs.pushUpToDate");
  });

  it("an edited draft can be pushed again", async () => {
    mocks.certs = [cert({ status: "draft", in_sync: false })];
    render(<ApprovalProvider><CertificatesPage /></ApprovalProvider>);
    await screen.findByRole("button", { name: /certs\.push/ });
    await new Promise((r) => setTimeout(r, 100));
    expect(screen.getByRole("button", { name: /certs\.push/ })).not.toHaveAttribute("disabled");      // (a read-only page disables the whole fieldset, not the button itself)
  });

  it("a push that found nothing to change says so, not rolled out", async () => {
    mocks.certs = [cert({ status: "draft", in_sync: false })];
    mocks.push.mockResolvedValue(cert({ in_sync: true, nothing_to_change: true }));
    render(<ApprovalProvider><CertificatesPage /></ApprovalProvider>);
    fireEvent.click(await screen.findByRole("button", { name: /certs\.push/ }));
    await waitFor(() => expect(mocks.toast).toHaveBeenCalled());
    expect(mocks.toast.mock.calls[0][0]).toBe("certs.certNothingToChange");
    expect(mocks.toast.mock.calls.map((c) => c[0])).not.toContain("certs.certPushed");
  });
});
