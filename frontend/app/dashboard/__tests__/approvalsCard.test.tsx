import { act, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { request, summary } from "@/test/approvals";

let rows: unknown[];
let held: string[];
let summaryAnswer: ReturnType<typeof summary>;
const listApprovals = vi.fn();

vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("@/components/LanguageProvider", async () => {
  const { englishLanguage } = await import("@/test/language");
  return { useLanguage: () => englishLanguage() };
});
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    api: {
      me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held }),
      approvalSummary: () => Promise.resolve(summaryAnswer),
      listApprovals: (...a: unknown[]) => { listApprovals(...a); return Promise.resolve(rows); },
    },
  };
});

import { ApprovalsCard } from "@/components/dashboard/ApprovalsCard";
import { refreshApprovals, resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";

beforeEach(() => {
  forgetPermissions();
  resetApprovalStore();
  listApprovals.mockClear();
  held = ["approvals.read", "approvals.decide"];
  summaryAnswer = summary({ open: 7, waiting_for_me: 4, mine_open: 1 });
});

describe("the approvals card (A-15, off ab Werk)", () => {
  it("asks only for open requests and shows the five oldest with a link, and the number waiting for the account", async () => {
    rows = Array.from({ length: 7 }, (_, i) => request({ id: `r${i}`, requested_at: `2026-12-0${7 - i}T08:00:00Z`, requested_by_name: `person${i}` }));
    render(<ApprovalsCard />);
    await waitFor(() => expect(listApprovals).toHaveBeenCalledWith({ status: "open", limit: 100 }));
    const links = await screen.findAllByRole("link", { name: /person/ });
    expect(links.map((l) => l.getAttribute("href"))).toEqual(["/approvals/r6", "/approvals/r5", "/approvals/r4", "/approvals/r3", "/approvals/r2"]);   // oldest first
    expect(screen.getByText("7 open requests")).toBeInTheDocument();
    expect(await screen.findByText("4 wait for your decision")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open all approvals" })).toHaveAttribute("href", "/approvals");
  });

  it("an account that cannot decide sees how many open requests are its own instead", async () => {
    held = ["approvals.read"];
    rows = [request({ id: "r1" })];
    render(<ApprovalsCard />);
    expect(await screen.findByText("1 is your own")).toBeInTheDocument();
    expect(screen.queryByText(/wait for your decision/)).toBeNull();
  });

  it("nothing open is one calm line; with the duty off it says that", async () => {
    rows = [];
    const first = render(<ApprovalsCard />);
    expect(await screen.findByText("Nothing is waiting for approval.")).toBeInTheDocument();
    expect(within(first.container).queryByRole("list")).toBeNull();
    first.unmount();
    resetApprovalStore();
    summaryAnswer = summary({ enabled: false });
    render(<ApprovalsCard />);
    expect(await screen.findByText("Approvals are switched off.")).toBeInTheDocument();
  });

  it("reads the list again when the shared summary moves, so the count and the badge do not disagree", async () => {
    rows = [request({ id: "r1" })];
    render(<ApprovalsCard />);
    expect(await screen.findByText("4 wait for your decision")).toBeInTheDocument();
    const before = listApprovals.mock.calls.length;
    rows = [request({ id: "r1" }), request({ id: "r2" })];
    summaryAnswer = summary({ open: 8, waiting_for_me: 5, mine_open: 1 });
    await act(async () => { await refreshApprovals(); });
    expect(await screen.findByText("2 open requests")).toBeInTheDocument();
    expect(listApprovals.mock.calls.length).toBeGreaterThan(before);
  });
});
