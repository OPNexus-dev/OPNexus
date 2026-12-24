import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import { detail, plan, summary } from "@/test/approvals";

// R18 F2: the page of one request. What is rolled out (field / before / after), whether it is outdated, who asked and when it expires, the
// history; the buttons "Approve and roll out" (grey with the reason when the person may not), "Reject" and "Withdraw".
const m = vi.hoisted(() => ({
  me: vi.fn(), getApproval: vi.fn(), listHosts: vi.fn(), approvalSummary: vi.fn(), listApprovals: vi.fn(), withdrawApproval: vi.fn(),
  approveApproval: vi.fn(), rejectApproval: vi.fn(), ruleManagementCheck: vi.fn(),
}));
const query = vi.hoisted(() => ({ value: "" }));
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", setLanguage: () => {},
  errorMessage: (e: unknown, fallback?: string) => `err:${(e as { code?: string }).code ?? fallback ?? "?"}`,
}));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn() }), useParams: () => ({ id: "r1" }), useSearchParams: () => new URLSearchParams(query.value) }));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import ApprovalDetailPage from "../[id]/page";
import { ApiError } from "@/lib/api";
import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";

const decider = ["approvals.read", "approvals.request", "approvals.decide"];
const operator = ["approvals.read", "approvals.request"];

async function open(d: ReturnType<typeof detail>, permissions: string[] = decider, width = 1440) {
  m.me.mockResolvedValue({ authenticated: true, username: "admin", permissions });
  m.getApproval.mockResolvedValue(d);
  setViewport(width);
  render(<ApprovalDetailPage />);
  await screen.findByRole("heading", { level: 1 });
  await act(async () => {});
}

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  query.value = "";
  resetApprovalStore(); forgetPermissions();
  m.listHosts.mockResolvedValue([{ id: "h1", name: "fw-a" }]);
  m.approvalSummary.mockResolvedValue(summary());
  m.listApprovals.mockResolvedValue([]);
  m.ruleManagementCheck.mockResolvedValue({ risk: "none", hosts: [] });
});

const approveButton = () => screen.queryByRole("button", { name: "approvals.decide.button" });

describe("what is shown", () => {
  it("the requester, the comment as plain text, the firewalls as links, the expiry, the changes as a table", async () => {
    await open(detail({ id: "r1", comment: "see <b>ticket</b> https://evil.example/x", requested_by_name: "olivia" }));
    expect(screen.getByText("olivia")).toBeInTheDocument();
    const comment = screen.getByTestId("request-comment");
    expect(comment).toHaveTextContent("see <b>ticket</b> https://evil.example/x");
    expect(comment.querySelector("a, b")).toBeNull();                      // text, not markup, not a link
    expect(screen.getByRole("link", { name: "fw-a" })).toHaveAttribute("href", "/hosts/h1");
    const changes = screen.getByRole("group", { name: "approvals.diff.title" });
    expect(within(changes).getByText("destination_net")).toBeInTheDocument();
    const before = within(changes).getByText("10.0.0.0/8");
    expect(before.className).toContain("font-mono");
    expect(within(changes).getByText("10.1.0.0/16")).toBeInTheDocument();
    expect(screen.getByText(/approvals.expires.in/)).toBeInTheDocument();
  });

  it("a field table of an account hides the personal rows' values with a word, leaves out unchanged empty rows and puts the identity first (RV3)", async () => {
    const hosts = [{ host_id: "h1", host_name: "fw-a", action: "update", message: null, changes: [
      { field: "shell", before: "", after: "/bin/sh" }, { field: "comment", before: "", after: "", personal_hidden: true }, { field: "expires", before: "", after: "" },
      { field: "name", before: "jdoe", after: "jdoe2" }] }];
    await open(detail({ id: "r1", preview: { hosts }, live_preview: null }));
    const changes = screen.getByRole("group", { name: "approvals.diff.title" });
    const labels = within(changes).getAllByRole("rowheader").map((th) => th.textContent);
    expect(labels).toHaveLength(3);                                         // "expires" (empty before and after) is not a row
    expect(within(changes).getAllByText("approvals.diff.personalHidden")).toHaveLength(2);
    expect(labels[0]).toMatch(/name/i);                                     // the identity first, then comment, then shell
    expect(labels[2]).toMatch(/shell/i);
  });

  it("a create request shows a dash, not the hidden word, in the BEFORE column; the hidden word is plain text, not monospace (RV4-V3)", async () => {
    const hosts = [{ host_id: "h1", host_name: "fw-a", action: "create", message: null, changes: [
      { field: "name", before: "", after: "jdoe" }, { field: "comment", before: "", after: "", personal_hidden: true }] }];
    await open(detail({ id: "r1", preview: { hosts }, live_preview: null }));
    const changes = screen.getByRole("group", { name: "approvals.diff.title" });
    const hidden = within(changes).getAllByText("approvals.diff.personalHidden");
    expect(hidden).toHaveLength(1);                                         // only the AFTER column
    expect(hidden[0].className).not.toContain("font-mono");
    const row = within(changes).getByRole("rowheader", { name: /comment/i }).closest("tr") as HTMLElement;
    expect(within(row).getAllByRole("cell")[0]).toHaveTextContent("—");
  });

  it("a ticket for a secret action is a permission, not a roll-out: its own words and no change table (U1)", async () => {
    await open(detail({ id: "r1", route_key: "fw_accounts.secret_ticket" }));
    expect(screen.getByTestId("ticket-note")).toHaveTextContent("approvals.detail.ticketNote");
    expect(screen.queryByRole("group", { name: "approvals.diff.title" })).toBeNull();
    expect(screen.getByRole("heading", { name: "approvals.detail.ticketChanges" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "approvals.decide.ticketButton" })).toBeInTheDocument();
    expect(approveButton()).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "approvals.decide.ticketButton" }));
    expect(await screen.findByText("approvals.decide.ticketIntro")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "approvals.decide.ticketSubmit" })).toBeInTheDocument();
  });

  it("an approved permission ticket reads 'Permission granted' in the result and in the history, not 'Rolled out' (R1 re-test)", async () => {
    await open(detail({ id: "r1", route_key: "fw_accounts.secret_ticket", status: "executed", decided_by_name: "admin", decided_at: "2026-12-05T09:00:00Z", self_approved: false, result: { status_code: 200, summary: { deployments: [] } } }));
    expect(screen.getByRole("heading", { name: "approvals.result.ticketTitle" })).toBeInTheDocument();
    expect(screen.getByText("approvals.result.ticketGranted")).toBeInTheDocument();
    const history = screen.getByRole("heading", { name: "approvals.history.title" }).closest("section") as HTMLElement;
    expect(history).toHaveTextContent("approvals.history.ticketGranted");
    expect(history).not.toHaveTextContent("approvals.history.executed");
  });

  it("RV27 F-3a: the header badge of a roll-out that a firewall refused is red 'rolled out with errors', next to the red banner", async () => {
    await open(detail({ id: "r1", status: "executed", can_decide: false, result: { summary: { deployments: [{ host_id: "h1", host_name: "fw-a", status: "error", message: "refused" }] } } }));
    expect(screen.getAllByText("approvals.status.executedWithError").length).toBeGreaterThan(0);
    expect(screen.queryByText("approvals.status.executed")).toBeNull();
    expect(screen.getByText("approvals.result.executedWithError")).toBeInTheDocument();
  });

  it("RV27 F-1: 'Open the object' links to the object's page while it exists and says it is gone otherwise", async () => {
    await open(detail({ id: "r1" }));
    expect(screen.getByRole("link", { name: "approvals.detail.openObject" })).toHaveAttribute("href", "/rules");
    expect(screen.queryByTestId("object-gone")).toBeNull();
  });

  it("RV27 F-1: a request whose object was deleted offers no link", async () => {
    await open(detail({ id: "r1", status: "executed", can_decide: false, object_gone: true }));
    expect(screen.queryByRole("link", { name: "approvals.detail.openObject" })).toBeNull();
    expect(screen.getByTestId("object-gone")).toHaveTextContent("approvals.detail.objectGone");
  });

  it("the history says who asked and what happened", async () => {
    await open(detail({ id: "r1", status: "executed", decided_by_name: "admin", decided_at: "2026-12-05T09:00:00Z", decision_comment: "fine", self_approved: false, result: { status_code: 200, summary: { deployments: [] } } }));
    const history = screen.getByRole("heading", { name: "approvals.history.title" }).closest("section") as HTMLElement;
    expect(history).toHaveTextContent("approvals.history.requested");
    expect(history).toHaveTextContent("approvals.history.approved");
    expect(history).toHaveTextContent("fine");
    expect(history).toHaveTextContent("approvals.history.executed");
    expect(screen.queryByRole("button", { name: "approvals.decide.button" })).toBeNull();     // nothing to decide any more
  });

  it("a self-approval carries its own badge", async () => {
    await open(detail({ id: "r1", status: "executed", self_approved: true, decided_by_name: "admin", decided_at: "2026-12-05T09:00:00Z" }));
    expect(screen.getAllByText("approvals.list.selfApproved").length).toBeGreaterThan(0);
  });

  it("a request that is outdated: the red banner, the picture from the time of the request, no way to approve", async () => {
    const filed = { ...plan(), hosts: [{ ...plan().hosts[0], changes: [{ field: "descr", before: "FILED-BEFORE", after: "FILED-AFTER" }] }] };
    await open(detail({ id: "r1", stale: true, can_decide: false, cannot_decide: "stale", preview: filed }));
    expect(screen.getByRole("alert")).toHaveTextContent("approvals.detail.stale");
    expect(screen.getByText("FILED-AFTER")).toBeInTheDocument();
    expect(screen.queryByText("10.1.0.0/16")).toBeNull();                  // the live picture is not shown
    expect(approveButton()).toBeDisabled();
  });

  it("a live picture that could not be computed says so and shows the stored one", async () => {
    await open(detail({ id: "r1", live_preview: null, live_error: { code: "HOST_REQUEST_FAILED" } }));
    expect(screen.getByRole("status")).toHaveTextContent("err:HOST_REQUEST_FAILED");
    expect(screen.getByText("10.1.0.0/16")).toBeInTheDocument();
  });

  it("a request that does not exist (or may not be seen) is a plain page, not an error box", async () => {
    m.me.mockResolvedValue({ authenticated: true, username: "admin", permissions: decider });
    m.getApproval.mockRejectedValue(new ApiError(404, "nf", "APPROVAL_NOT_FOUND"));
    render(<ApprovalDetailPage />);
    expect(await screen.findByText("approvals.detail.notFound")).toBeInTheDocument();
  });
});

describe("the decision buttons", () => {
  it("an approver may approve another person's request: the button works and opens the dialog", async () => {
    await open(detail({ id: "r1", can_decide: true }));
    expect(approveButton()).toBeEnabled();
    fireEvent.click(approveButton()!);
    expect(await screen.findByRole("dialog")).toHaveTextContent("approvals.decide.title");
  });

  it("the own request: the button is grey and the reason is written next to it (not only in a tooltip)", async () => {
    await open(detail({ id: "r1", can_decide: false, cannot_decide: "own_request", requested_by_name: "admin" }));
    expect(approveButton()).toBeDisabled();
    expect(approveButton()).toHaveAttribute("aria-describedby", "approve-reason");
    expect(document.getElementById("approve-reason")).toHaveTextContent("approvals.decide.cannot.own_request");
    fireEvent.click(approveButton()!);
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("a missing right names it", async () => {
    await open(detail({ id: "r1", can_decide: false, cannot_decide: "permission", missing_permission: "policy.deploy" }));
    expect(approveButton()).toBeDisabled();
    expect(document.getElementById("approve-reason")).toHaveTextContent("policy.deploy");
  });

  it("RV21a A3: Reject is grey too when the right of the stored call is missing, with the same reason; for the own request it stays available", async () => {
    await open(detail({ id: "r1", can_decide: false, cannot_decide: "permission", missing_permission: "accounts.deploy" }));
    const reject = screen.getByRole("button", { name: "approvals.reject.button" });
    expect(reject).toBeDisabled();
    expect(reject).toHaveAttribute("aria-describedby", "approve-reason");
    fireEvent.click(reject);
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("RV21a A3: the own request can still be rejected (only the approval is refused)", async () => {
    await open(detail({ id: "r1", can_decide: false, cannot_decide: "own_request", requested_by_name: "admin" }));
    expect(screen.getByRole("button", { name: "approvals.reject.button" })).toBeEnabled();
  });

  it("an expired request cannot be approved either, and says why", async () => {
    await open(detail({ id: "r1", can_decide: false, cannot_decide: "expired" }));
    expect(approveButton()).toBeDisabled();
    expect(document.getElementById("approve-reason")).toHaveTextContent("approvals.decide.cannot.expired");
  });

  it("an account without the approval right sees no decision buttons at all, only the withdrawal of its own", async () => {
    await open(detail({ id: "r1", can_decide: false, cannot_decide: "permission", can_withdraw: true, requested_by_name: "admin" }), operator);
    expect(approveButton()).toBeNull();
    expect(screen.queryByRole("button", { name: "approvals.reject.button" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "approvals.list.withdraw" }));
    await waitFor(() => expect(m.withdrawApproval).toHaveBeenCalledWith("r1"));
  });

  it("'Reject' opens the dialog that needs a reason", async () => {
    await open(detail({ id: "r1" }));
    fireEvent.click(screen.getByRole("button", { name: "approvals.reject.button" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("button", { name: "approvals.reject.submit" })).toBeDisabled();
  });

  it("?reject=1 (from the list) opens the reject dialog once, for an approver, on an open request", async () => {
    query.value = "reject=1";
    await open(detail({ id: "r1" }));
    expect(await screen.findByRole("dialog")).toHaveTextContent("approvals.reject.title");
  });

  it("?reject=1 opens nothing for an account that cannot decide, or for a request that is closed", async () => {
    query.value = "reject=1";
    await open(detail({ id: "r1" }), operator);
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});

describe("a phone", () => {
  it("the decision buttons are a bar at the bottom with finger-sized buttons, and the changes of a firewall fold away", async () => {
    await open(detail({ id: "r1" }), decider, 390);
    const bar = screen.getByTestId("decision-bar");
    expect(bar.className).toContain("fixed");
    expect(bar.className).toContain("bottom-0");
    expect(bar.firstElementChild?.className).toContain("min-h-11");
    expect(within(bar).getByRole("button", { name: "approvals.decide.button" })).toBeInTheDocument();
    const host = screen.getByTestId("approval-host");
    expect(host.tagName).toBe("DETAILS");
    expect(host.hasAttribute("open")).toBe(false);
    expect(document.querySelector("table")).toBeNull();                    // the changes read as blocks, not as a table
    expect(host).toHaveTextContent("10.1.0.0/16");
    expect(host.querySelector("summary svg")).not.toBeNull();                // a visible expand control, not only a bare line (RV3, R14)
    expect(host.querySelector("summary")).toHaveTextContent("approvals.diff.showChanges");
  });

  it("on a desktop the bar is part of the page head and the changes are a table", async () => {
    await open(detail({ id: "r1" }));
    expect(screen.getByTestId("decision-bar").className).not.toContain("fixed");
    expect(document.querySelector("table")).not.toBeNull();
    expect(screen.getByTestId("approval-host").tagName).toBe("DIV");
  });
});

describe("a bulk request and a network change", () => {
  it("one section per object", async () => {
    await open(detail({ id: "r1", route_key: "rules.bulk_deploy", live_preview: { items: [{ object: "Rule A", preview: plan() }, { object: "Rule B", preview: plan() }] } }));
    const group = screen.getByRole("group", { name: "approvals.diff.title" });
    expect(within(group).getByRole("heading", { name: "Rule A" })).toBeInTheDocument();
    expect(within(group).getByRole("heading", { name: "Rule B" })).toBeInTheDocument();
  });

  it("a network change reads its changes from the top and words its findings with the network catalog", async () => {
    await open(detail({
      id: "r1", route_key: "network.execute",
      live_preview: { can_execute: true, requires_acknowledgement: true, blocks: [], risks: [{ code: "mgmt_iface", params: { iface: "lan" } }], warnings: [], changes: [{ field: "ipaddr", before: "10.0.0.1", after: "10.0.0.2" }] },
    }));
    const group = screen.getByRole("group", { name: "approvals.diff.title" });
    expect(within(group).getByText("network.field.ipaddr")).toBeInTheDocument();
    expect(within(group).getByText("10.0.0.2").className).toContain("font-mono");
    expect(group).toHaveTextContent("network.risks.mgmt_iface");
  });
});
