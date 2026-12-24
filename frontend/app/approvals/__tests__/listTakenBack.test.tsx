import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import { request, summary } from "@/test/approvals";

// RV21a C2: the list shows the amber "taken back automatically" for a request whose roll-out the firewall took back, like the detail does.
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

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  resetApprovalStore(); forgetPermissions();
  m.me.mockResolvedValue({ authenticated: true, username: "admin", permissions: ["approvals.read", "approvals.request", "approvals.decide"] });
  m.approvalSummary.mockResolvedValue(summary({}));
  m.listHosts.mockResolvedValue([{ id: "h1", name: "fw-a" }]);
});

describe("the Approvals list after an automatic revert", () => {
  it("shows the amber badge for the taken-back request and the green one for a confirmed request", async () => {
    m.listApprovals.mockResolvedValue([
      request({ id: "back", status: "executed", result: { summary: { deployments: [{ host_id: "h1", host_name: "fw-a", status: "reverted" }] } } }),
      request({ id: "ok", status: "executed", result: { summary: { deployments: [{ host_id: "h1", host_name: "fw-a", status: "success" }] } } }),
    ]);
    setViewport(1440);
    render(<ApprovalsPage />);
    await screen.findByRole("heading", { level: 1 });
    await act(async () => {});
    fireEvent.click(screen.getByRole("radio", { name: "approvals.list.view.all" }));
    await waitFor(() => expect(document.querySelector("[data-row-id=\"back\"]")).not.toBeNull());
    const back = document.querySelector("[data-row-id=\"back\"]")!;
    const ok = document.querySelector("[data-row-id=\"ok\"]")!;
    expect(back.textContent).toContain("approvals.status.takenBack");
    expect(back.textContent).not.toContain("approvals.status.executed");
    expect(ok.textContent).toContain("approvals.status.executed");
  });

  it("RV27 F-3a: a firewall that refused the change makes the badge red 'rolled out with errors', never the green 'Rolled out'", async () => {
    m.listApprovals.mockResolvedValue([
      request({ id: "bad", status: "executed", result: { summary: { deployments: [{ host_id: "h1", host_name: "fw-a", status: "error", message: "not confirmed by the firewall" }] } } }),
      request({ id: "mixed", status: "executed", result: { summary: { deployments: [{ host_id: "h1", host_name: "fw-a", status: "success" }, { host_id: "h2", host_name: "fw-b", status: "failed" }] } } }),
      request({ id: "ok", status: "executed", result: { summary: { deployments: [{ host_id: "h1", host_name: "fw-a", status: "success" }] } } }),
    ]);
    setViewport(1440);
    render(<ApprovalsPage />);
    await screen.findByRole("heading", { level: 1 });
    await act(async () => {});
    fireEvent.click(screen.getByRole("radio", { name: "approvals.list.view.all" }));
    await waitFor(() => expect(document.querySelector("[data-row-id=\"bad\"]")).not.toBeNull());
    for (const id of ["bad", "mixed"]) {
      const row = document.querySelector(`[data-row-id="${id}"]`)!;
      expect(row.textContent).toContain("approvals.status.executedWithError");
      expect(Array.from(row.querySelectorAll("span")).some((el) => el.textContent === "approvals.status.executed")).toBe(false);
    }
    const ok = document.querySelector("[data-row-id=\"ok\"]")!;
    expect(ok.textContent).toContain("approvals.status.executed");
    expect(ok.textContent).not.toContain("executedWithError");
  });

  it("RV21a: the red 'outdated' counter only counts requests of the last 7 days", async () => {
    const day = 24 * 3600 * 1000;
    m.listApprovals.mockResolvedValue([
      request({ id: "old", status: "stale", requested_at: new Date(Date.now() - 17 * day).toISOString(), decided_at: null }),
      request({ id: "new", status: "stale", requested_at: new Date(Date.now() - 1 * day).toISOString(), decided_at: null }),
    ]);
    setViewport(1440);
    render(<ApprovalsPage />);
    await screen.findByRole("heading", { level: 1 });
    await act(async () => {});
    const chip = screen.getByText("approvals.list.chip.stale").closest("button")!;
    expect(chip.textContent).toContain("1");
    expect(chip.textContent).not.toContain("2");
  });
});
