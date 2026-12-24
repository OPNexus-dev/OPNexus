import { act, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import { request, summary } from "@/test/approvals";

// RV19 F-A4: until the names of the firewalls are here, the column shows a placeholder, not the start of an id.
const m = vi.hoisted(() => ({ me: vi.fn(), listApprovals: vi.fn(), listHosts: vi.fn(), approvalSummary: vi.fn() }));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn(), replace: vi.fn() }), usePathname: () => "/approvals", useSearchParams: () => new URLSearchParams() }));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", setLanguage: () => {}, errorMessage: () => "err",
}));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import ApprovalsPage from "../page";
import { forgetPermissions } from "@/lib/usePermissions";
import { resetApprovalStore } from "@/lib/approval";

const ID = "433fecfb-1111-2222-3333-444455556666";
let release: (hosts: unknown[]) => void;

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  resetApprovalStore(); forgetPermissions();
  m.me.mockResolvedValue({ authenticated: true, username: "admin", permissions: ["approvals.read", "approvals.request", "approvals.decide"] });
  m.approvalSummary.mockResolvedValue(summary({ open: 1, waiting_for_me: 1 }));
  m.listApprovals.mockResolvedValue([request({ id: "a", host_ids: [ID] })]);
  m.listHosts.mockImplementation(() => new Promise((resolve) => { release = resolve; }));
});

describe("the Approvals list while the firewalls are loading", () => {
  it("shows a placeholder, then the name", async () => {
    setViewport(1440);
    render(<ApprovalsPage />);
    await screen.findByRole("heading", { level: 1 });
    await act(async () => {});
    expect(document.querySelector("[data-row-id=\"a\"]")).not.toBeNull();
    expect(screen.queryByText("433fecfb")).toBeNull();
    expect(document.querySelector("[data-row-id=\"a\"] [role=\"status\"]")).not.toBeNull();
    await act(async () => { release([{ id: ID, name: "fw-a" }]); });
    expect(screen.getAllByText("fw-a").length).toBeGreaterThan(0);
    expect(document.querySelector("[data-row-id=\"a\"] [role=\"status\"]")).toBeNull();
  });
  it("falls back to the id fragment only when the list of firewalls cannot be read", async () => {
    m.listHosts.mockRejectedValue(new Error("down"));
    setViewport(1440);
    render(<ApprovalsPage />);
    await screen.findByRole("heading", { level: 1 });
    await act(async () => {});
    expect(screen.getAllByText("433fecfb").length).toBeGreaterThan(0);
  });
});
