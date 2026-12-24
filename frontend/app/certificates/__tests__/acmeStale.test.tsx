import { configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// RV15b M9: after a failed ACME action "Yes, issue" does not stay armed (a second click would go to the real CA again), the card is read again, and a push whose
// answer says "error" does not get a green toast.
configure({ asyncUtilTimeout: 3000 });
const mocks = vi.hoisted(() => ({ toast: vi.fn(), sign: vi.fn(), listRequests: vi.fn(), pushRequest: vi.fn() }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams("tab=acme") }));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: (...a: unknown[]) => mocks.toast(...a) }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "admin", permissions: [] }),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw1", status: "online" }]),
    getHostCertificates: () => Promise.resolve([]),
    listManagedCertificates: () => Promise.resolve([]),
    listAcmeAccounts: () => Promise.resolve([{ id: "a1", name: "acct", status: "success", message: null, register_status: null }]),
    listAcmeCertificateRequests: (...a: unknown[]) => mocks.listRequests(...a),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    signAcmeCertificateRequest: (...a: unknown[]) => mocks.sign(...a),
    pushAcmeCertificateRequest: (...a: unknown[]) => mocks.pushRequest(...a),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import CertificatesPage from "../page";
import { ApprovalProvider } from "@/components/ApprovalRequestDialog";
import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";
import { setViewport } from "@/test/viewport";

const request = (over: Record<string, unknown> = {}) => ({ id: "r1", name: "web", host_id: "h1", account_id: "a1", opnsense_uuid: "u1", status: "success", message: null, sign_status: null, sign_message: null, remote_status_code: null, remote_status_last_update: null, remote_last_update: null, renew_interval: 60, ...over });

beforeEach(() => {
  forgetPermissions(); resetApprovalStore(); setViewport(1440);
  Object.values(mocks).forEach((m) => m.mockReset());
  mocks.listRequests.mockResolvedValue([request()]);
});

async function openIssue() {
  render(<ApprovalProvider><CertificatesPage /></ApprovalProvider>);
  fireEvent.click(await screen.findByRole("tab", { name: "certs.tabAcme" }));
  fireEvent.click(await screen.findByRole("button", { name: /certs\.issueNow/ }));
  fireEvent.click(await screen.findByRole("button", { name: "acme.warningUnderstood" }));
}

describe("ACME actions (RV15b M9)", () => {
  it("a failed issuance disarms 'Yes, issue' and reads the card again", async () => {
    mocks.sign.mockRejectedValue(new Error("502 from the CA"));
    await openIssue();
    const reads = mocks.listRequests.mock.calls.length;
    fireEvent.click(await screen.findByRole("button", { name: /acme\.yes/ }));
    await waitFor(() => expect(mocks.sign).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(screen.getAllByRole("alert")).toHaveLength(2));       // the warning and the error line
    expect(screen.queryByRole("button", { name: /acme\.yes/ })).toBeNull();                 // not armed any more: a second click needs the warning again
    expect(screen.getByRole("button", { name: "acme.warningUnderstood" })).toBeInTheDocument();
    await waitFor(() => expect(mocks.listRequests.mock.calls.length).toBeGreaterThan(reads));
    expect(mocks.sign).toHaveBeenCalledTimes(1);
  });

  it("an answer that says sign_status error gets a red toast, not the green 'triggered'", async () => {
    mocks.sign.mockResolvedValue(request({ sign_status: "error", sign_message: "CA refused" }));
    await openIssue();
    fireEvent.click(await screen.findByRole("button", { name: /acme\.yes/ }));
    await waitFor(() => expect(mocks.toast).toHaveBeenCalled());
    expect(mocks.toast.mock.calls[0][1]).toBe("danger");
    expect(mocks.toast.mock.calls.some((c) => c[1] === "success")).toBe(false);
  });

  it("a push whose answer says error gets a red toast", async () => {
    mocks.pushRequest.mockResolvedValue(request({ status: "error", message: "refused" }));
    render(<ApprovalProvider><CertificatesPage /></ApprovalProvider>);
    fireEvent.click(await screen.findByRole("tab", { name: "certs.tabAcme" }));
    fireEvent.click((await screen.findAllByRole("button", { name: /^certs\.push$|certs\.push\b/ })).at(-1)!);
    await waitFor(() => expect(mocks.toast).toHaveBeenCalled());
    expect(mocks.toast.mock.calls[0][1]).toBe("danger");
  });
});
