import { configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// R18 F1 on the certificates page: pushing or deleting a managed certificate, or an ACME action, may need an approval.
configure({ asyncUtilTimeout: 5000 });

const mocks = vi.hoisted(() => ({ calls: [] as string[], requestApproval: vi.fn(), toast: vi.fn() }));
vi.mock("next/navigation", () => ({ usePathname: () => "/certificates/trust", useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams("cert=c1") }));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: (...a: unknown[]) => mocks.toast(...a) }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const refuse = (name: string) => (id: string) => {
    mocks.calls.push(`${name}:${id}`);
    const error = new actual.ApiError(409, "approval", "APPROVAL_REQUIRED", { hosts: "fw1", host_ids: ["h1"], route_key: name, can_request: true } as never);
    error.call = { method: "POST", path: `/api/certificates/managed/${id}/push`, query: {}, body: null };
    return Promise.reject(error);
  };
  const cert = { id: "c1", host_id: "h1", description: "Web cert", action: "import", commonname: "fw1", status: "synced", message: null, deployments: [] };
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "admin", permissions: [] }),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw1", status: "online" }]),
    getHostCertificates: () => Promise.resolve([]),
    listManagedCertificates: () => Promise.resolve([cert]),
    listAcmeAccounts: () => Promise.resolve([]),
    listAcmeCertificateRequests: () => Promise.resolve([]),
    approvalSummary: () => Promise.resolve({ enabled: true, mode: "all", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    requestApproval: (...a: unknown[]) => mocks.requestApproval(...a),
    pushManagedCertificate: refuse("push"),
    deleteManagedCertificate: refuse("delete"),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import CertificatesPage from "../page";
import { ApprovalProvider } from "@/components/ApprovalRequestDialog";
import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";
import { setViewport } from "@/test/viewport";

beforeEach(() => {
  forgetPermissions(); resetApprovalStore(); setViewport(1440);
  mocks.calls.length = 0; mocks.toast.mockReset();
  mocks.requestApproval.mockReset().mockResolvedValue({ id: "req-1", status: "open", expires_at: "2026-12-08T10:00:00Z" });
});

async function fileRequestAndClose() {
  await screen.findByRole("dialog", { name: "approvals.request.title" });
  fireEvent.click(screen.getByRole("button", { name: "approvals.request.submit" }));
  await screen.findByText("approvals.request.doneTitle");
  fireEvent.click(screen.getAllByRole("button", { name: "common.close" }).at(-1)!);
  await waitFor(() => expect(screen.queryByRole("dialog", { name: "approvals.request.title" })).toBeNull());
  await new Promise((r) => setTimeout(r, 30));
}

describe("certificates page and approvals", () => {
  it("pushing a managed certificate that needs an approval opens the request dialog, once, and shows no success", async () => {
    render(<ApprovalProvider><CertificatesPage /></ApprovalProvider>);
    fireEvent.click(await screen.findByRole("button", { name: /certs\.push/ }));
    await fileRequestAndClose();
    expect(mocks.calls).toEqual(["push:c1"]);
    expect(mocks.requestApproval).toHaveBeenCalledTimes(1);
    expect(mocks.toast).not.toHaveBeenCalled();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("deleting it asks for an approval the same way", async () => {
    render(<ApprovalProvider><CertificatesPage /></ApprovalProvider>);
    fireEvent.click(await screen.findByRole("button", { name: /common\.delete|certs\.delete/ }));
    await fileRequestAndClose();
    expect(mocks.calls).toEqual(["delete:c1"]);
    expect(mocks.toast).not.toHaveBeenCalled();
  });
});
