import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { detail, plan, request } from "@/test/approvals";

// R18 F2: the decision dialog. "Approve and roll out" is one act with the findings in front of the approver: the acknowledgement of R12 (a tick),
// a network change's tick plus the firewall's name, a VPN's second step; "Reject" needs a reason; and what the roll-out answered is shown with
// "Confirm now" while the window of the automatic revert runs.
const m = vi.hoisted(() => ({
  approveApproval: vi.fn(), rejectApproval: vi.fn(), confirmRule: vi.fn(), bulkConfirmRules: vi.fn(), confirmAlias: vi.fn(), confirmOrder: vi.fn(),
  ruleManagementCheck: vi.fn(), ipsecManagementCheck: vi.fn(), bulkManagementCheck: vi.fn(), moveManagementCheck: vi.fn(),
  approvalSummary: vi.fn(), listApprovals: vi.fn(), getApproval: vi.fn(),
}));
const confirmAnswer = vi.hoisted(() => ({ value: true, asked: [] as string[] }));
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text,
  locale: "en-GB",
  language: "en",
  setLanguage: () => {},
  errorMessage: (e: unknown, fallback?: string) => `err:${(e as { code?: string }).code ?? fallback ?? "?"}`,
}));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => (text: string) => { confirmAnswer.asked.push(text); return Promise.resolve(confirmAnswer.value); } }));

import { ApiError } from "@/lib/api";
import { ApprovalDecisionDialog, confirmCall, guardFor } from "@/components/ApprovalDecisionDialog";
import type { ApprovalDetail } from "@/lib/api";

const risk = (hostName = "fw-a") => ({ risk: "blocks", hosts: [{ host_id: "h1", host_name: hostName, status: "ok", risk: "blocks", opnexus_address_known: true, findings: [{ who: "opnexus", sure: true }] }] });
const safe = () => ({ risk: "none", hosts: [] });
const executed = (over: Record<string, unknown> = {}, requestOver: Record<string, unknown> = {}) => ({
  request: request({ status: "executed", ...requestOver }), result: { status_code: 200, summary: { deployments: [{ host_id: "h1", host_name: "fw-a", status: "success" }] }, ...over },
});

const hostNames = { h1: "fw-a", h2: "fw-b" };
function open(d: ApprovalDetail, mode: "approve" | "reject" = "approve") {
  const onClose = vi.fn(); const onDecided = vi.fn();
  render(<ApprovalDecisionDialog request={d} mode={mode} hostNames={hostNames} onClose={onClose} onDecided={onDecided} />);
  return { onClose, onDecided };
}
const approveButton = () => screen.getByRole("button", { name: "approvals.decide.submit" });

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  confirmAnswer.value = true; confirmAnswer.asked.length = 0;
  m.ruleManagementCheck.mockResolvedValue(safe());
  m.ipsecManagementCheck.mockResolvedValue(safe());
  m.bulkManagementCheck.mockResolvedValue(safe());
  m.approvalSummary.mockResolvedValue({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 });
  m.listApprovals.mockResolvedValue([]);
});

describe("approve", () => {
  it("rolls out with the approver's comment and shows the result", async () => {
    m.approveApproval.mockResolvedValue(executed());
    const { onDecided } = open(detail({ id: "a1", summary: { code: "approvals.summary.rules.deploy", params: { name: "Web" } } }));
    expect(screen.getByText(/approvals.summary.rules.deploy/)).toBeInTheDocument();
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "ok from me" } });
    fireEvent.click(approveButton());
    await waitFor(() => expect(m.approveApproval).toHaveBeenCalledTimes(1));
    expect(m.approveApproval).toHaveBeenCalledWith("a1", { comment: "ok from me", acknowledge_management_risk: false, acknowledge_network_risk: false });
    await screen.findByText("approvals.result.executed");
    expect(screen.getByText("fw-a")).toBeInTheDocument();
    expect(onDecided).toHaveBeenCalled();
  });

  it("sends no comment key when none was typed, and only once for a double click", async () => {
    let finish: (v: unknown) => void = () => {};
    m.approveApproval.mockReturnValue(new Promise((r) => { finish = r; }));
    open(detail({ id: "a1" }));
    fireEvent.click(approveButton());
    fireEvent.click(approveButton());
    expect(m.approveApproval).toHaveBeenCalledTimes(1);
    expect(m.approveApproval.mock.calls[0][1]).not.toHaveProperty("comment");
    await act(async () => finish(executed()));
  });

  it("Ctrl+Enter in the comment field sends", async () => {
    m.approveApproval.mockResolvedValue(executed());
    open(detail({ id: "a1" }));
    fireEvent.keyDown(screen.getByRole("textbox"), { key: "Enter", ctrlKey: true });
    await waitFor(() => expect(m.approveApproval).toHaveBeenCalledTimes(1));
  });
});

describe("R12: the finding is in front of the approver", () => {
  it("a sure finding needs the tick before the button works, and the tick goes with the call", async () => {
    m.ruleManagementCheck.mockResolvedValue(risk());
    m.approveApproval.mockResolvedValue(executed());
    open(detail({ id: "a1" }));
    const tick = await screen.findByRole("checkbox");
    await waitFor(() => expect(approveButton()).toBeDisabled());       // (the hint reports its finding to the dialog just after it appears)
    fireEvent.click(tick);
    await waitFor(() => expect(approveButton()).toBeEnabled());
    fireEvent.click(approveButton());
    await waitFor(() => expect(m.approveApproval).toHaveBeenCalled());
    expect(m.approveApproval.mock.calls[0][1]).toMatchObject({ acknowledge_management_risk: true });
  });

  it("asks the check of the object with the action and the firewall of the stored call", async () => {
    open(detail({ id: "a1", route_key: "rules.remove", items: [{ object_kind: "rule", object_id: "r9", action: "remove", host_id: "h2" }] }));
    await waitFor(() => expect(m.ruleManagementCheck).toHaveBeenCalledWith("r9", "remove", "h2"));
  });

  it("without a finding there is no tick and the call carries no acknowledgement", async () => {
    m.approveApproval.mockResolvedValue(executed());
    open(detail({ id: "a1" }));
    await waitFor(() => expect(m.ruleManagementCheck).toHaveBeenCalled());
    expect(screen.queryByRole("checkbox")).toBeNull();
    fireEvent.click(approveButton());
    await waitFor(() => expect(m.approveApproval).toHaveBeenCalled());
    expect(m.approveApproval.mock.calls[0][1].acknowledge_management_risk).toBe(false);
  });

  it("when the server refuses with MANAGEMENT_PATH_AT_RISK anyway (no pre-check), the approver is asked and the call is repeated with the acknowledgement", async () => {
    m.approveApproval
      .mockRejectedValueOnce(new ApiError(409, "x", "MANAGEMENT_PATH_AT_RISK", { hosts: "fw-a" }))
      .mockResolvedValueOnce(executed());
    open(detail({ id: "a1", route_key: "outbound_nat.deploy", items: [{ object_kind: "outbound_nat", object_id: "o1", action: "deploy", host_id: null }] }));
    fireEvent.click(approveButton());
    await waitFor(() => expect(m.approveApproval).toHaveBeenCalledTimes(2));
    expect(confirmAnswer.asked[0]).toContain("fw-a");
    expect(m.approveApproval.mock.calls[0][1].acknowledge_management_risk).toBe(false);
    expect(m.approveApproval.mock.calls[1][1].acknowledge_management_risk).toBe(true);
  });

  it("declining that question ends it: one call, no result", async () => {
    confirmAnswer.value = false;
    m.approveApproval.mockRejectedValue(new ApiError(409, "x", "MANAGEMENT_PATH_AT_RISK", { hosts: "fw-a" }));
    open(detail({ id: "a1", route_key: "outbound_nat.deploy", items: [{ object_kind: "outbound_nat", object_id: "o1", action: "deploy", host_id: null }] }));
    fireEvent.click(approveButton());
    await waitFor(() => expect(confirmAnswer.asked).toHaveLength(1));
    await act(async () => {});
    expect(m.approveApproval).toHaveBeenCalledTimes(1);
    expect(screen.queryByText("approvals.result.executed")).toBeNull();
    expect(approveButton()).toBeEnabled();
  });
});

describe("a network change: the tick and the firewall's name", () => {
  const net = (over: Record<string, unknown> = {}) => detail({
    id: "n1", route_key: "network.execute", host_ids: ["h1"],
    summary: { code: "approvals.summary.network.execute", params: { name: "fw-a", object: "vlan", change: "del" } },
    items: [{ object_kind: "network", object_id: null, action: "execute", host_id: "h1" }],
    live_preview: { token: "n", can_execute: true, requires_acknowledgement: true, blocks: [], risks: [], warnings: [], changes: [{ field: "descr", before: "a", after: "b" }] },
    ...over,
  });

  it("stays grey until the box is ticked AND the name is typed exactly", async () => {
    m.approveApproval.mockResolvedValue(executed());
    open(net());
    expect(approveButton()).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox"));
    expect(approveButton()).toBeDisabled();
    const name = screen.getByRole("textbox", { name: /network.change.typeHost/ });
    fireEvent.change(name, { target: { value: "fw-" } });
    expect(approveButton()).toBeDisabled();
    fireEvent.change(name, { target: { value: "fw-a" } });
    expect(approveButton()).toBeEnabled();
    fireEvent.click(approveButton());
    await waitFor(() => expect(m.approveApproval).toHaveBeenCalled());
    expect(m.approveApproval.mock.calls[0][1]).toMatchObject({ acknowledge_network_risk: true });
  });

  it("a change without a finding asks for nothing; the server's NETWORK_ACK_REQUIRED then brings the fields", async () => {
    m.approveApproval.mockRejectedValueOnce(new ApiError(409, "x", "NETWORK_ACK_REQUIRED", { reasons: "x" }));
    open(net({ live_preview: { token: "n", can_execute: true, requires_acknowledgement: false, blocks: [], risks: [], warnings: [], changes: [] } }));
    expect(screen.queryByRole("checkbox")).toBeNull();
    fireEvent.click(approveButton());
    await screen.findByRole("checkbox");
    expect(screen.getByRole("alert")).toHaveTextContent("err:NETWORK_ACK_REQUIRED");
    expect(approveButton()).toBeDisabled();
  });
});

describe("a VPN: the second step", () => {
  it("shows the warning and arms before the real button appears; nothing is sent by the first one", async () => {
    m.approveApproval.mockResolvedValue(executed());
    m.ipsecManagementCheck.mockResolvedValue(safe());
    open(detail({ id: "v1", route_key: "ipsec.deploy", items: [{ object_kind: "ipsec", object_id: "t1", action: "deploy", host_id: null }] }));
    expect(screen.getByText("approvals.decide.vpnWarning")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "approvals.decide.submit" })).toBeNull();
    fireEvent.click(await screen.findByRole("button", { name: "review.armWarning" }));
    expect(m.approveApproval).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "approvals.decide.submit" }));
    await waitFor(() => expect(m.approveApproval).toHaveBeenCalledTimes(1));
    expect(m.ipsecManagementCheck).toHaveBeenCalledWith("t1", "deploy", undefined);
  });

  it("Ctrl+Enter does not skip the second step: before arming, nothing is sent", async () => {
    m.approveApproval.mockResolvedValue(executed());
    m.ipsecManagementCheck.mockResolvedValue(safe());
    open(detail({ id: "v2", route_key: "ipsec.deploy", items: [{ object_kind: "ipsec", object_id: "t1", action: "deploy", host_id: null }] }));
    await screen.findByRole("button", { name: "review.armWarning" });
    fireEvent.keyDown(screen.getByRole("textbox"), { key: "Enter", ctrlKey: true });
    await act(async () => {});
    expect(m.approveApproval).not.toHaveBeenCalled();
  });
});

describe("reject", () => {
  it("needs a reason, then sends it and closes", async () => {
    m.rejectApproval.mockResolvedValue(request({ status: "rejected" }));
    const { onClose, onDecided } = open(detail({ id: "r1" }), "reject");
    const button = screen.getByRole("button", { name: "approvals.reject.submit" });
    expect(button).toBeDisabled();
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "   " } });
    expect(button).toBeDisabled();
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "wrong subnet" } });
    expect(button).toBeEnabled();
    fireEvent.click(button);
    await waitFor(() => expect(m.rejectApproval).toHaveBeenCalledWith("r1", "wrong subnet"));
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    expect(onDecided).toHaveBeenCalled();
    expect(m.approveApproval).not.toHaveBeenCalled();
  });

  it("does not complain about the missing reason before anything was typed, then does after the field was touched (R1 re-test)", () => {
    open(detail({ id: "r1" }), "reject");
    expect(screen.queryByText("approvals.reject.commentNeeded")).toBeNull();
    const box = screen.getByRole("textbox");
    fireEvent.change(box, { target: { value: "x" } });
    expect(screen.queryByText("approvals.reject.commentNeeded")).toBeNull();
    fireEvent.change(box, { target: { value: "" } });
    const note = screen.getByText("approvals.reject.commentNeeded");
    expect(note.className).toContain("block");          // its own line, not run together with the label ("Reason (required)A reason is required.")
    expect(box).toHaveAttribute("aria-invalid", "true");
  });

  it("leaving the empty field, or trying Ctrl+Enter without a reason, shows the message too", () => {
    open(detail({ id: "r1" }), "reject");
    const box = screen.getByRole("textbox");
    fireEvent.blur(box);
    expect(screen.getByText("approvals.reject.commentNeeded")).toBeInTheDocument();
  });

  it("Ctrl+Enter on an empty reason shows the message and sends nothing", () => {
    open(detail({ id: "r1" }), "reject");
    fireEvent.keyDown(screen.getByRole("textbox"), { key: "Enter", ctrlKey: true });
    expect(screen.getByText("approvals.reject.commentNeeded")).toBeInTheDocument();
    expect(m.rejectApproval).not.toHaveBeenCalled();
  });

  it("a reject dialog never shows the approval controls (no tick, no arming)", () => {
    open(detail({ id: "r1", route_key: "ipsec.deploy" }), "reject");
    expect(screen.queryByText("approvals.decide.vpnWarning")).toBeNull();
    expect(screen.queryByRole("button", { name: "review.armWarning" })).toBeNull();
    expect(m.ipsecManagementCheck).not.toHaveBeenCalled();
  });
});

describe("a permission (ticket) approval", () => {
  it("says 'Permission granted', not 'Approved and rolled out', and titles the result as the approval's", async () => {
    m.approveApproval.mockResolvedValue(executed({}, { route_key: "fw_accounts.secret_ticket" }));
    open(detail({ id: "t1", route_key: "fw_accounts.secret_ticket" }));
    fireEvent.click(screen.getByRole("button", { name: "approvals.decide.ticketSubmit" }));
    expect(await screen.findByText("approvals.result.ticketGranted")).toBeInTheDocument();
    expect(screen.queryByText("approvals.result.executed")).toBeNull();
    expect(screen.getByRole("dialog", { name: "approvals.result.ticketTitle" })).toBeInTheDocument();
  });

  it("an ordinary change still reads 'Approved and rolled out'", async () => {
    m.approveApproval.mockResolvedValue(executed());
    open(detail({ id: "a1" }));
    fireEvent.click(approveButton());
    expect(await screen.findByText("approvals.result.executed")).toBeInTheDocument();
    expect(screen.queryByText("approvals.result.ticketGranted")).toBeNull();
  });
});

describe("after the roll-out", () => {
  const pending = (seconds = 90) => ({ host_id: "h1", host_name: "fw-a", status: "pending", revert_deadline: new Date(Date.now() + seconds * 1000).toISOString() });

  it("a running window shows the countdown and 'Confirm now', which confirms the object", async () => {
    m.approveApproval.mockResolvedValue(executed({ summary: { deployments: [pending()] } }, { items: [{ object_kind: "rule", object_id: "r7", action: "deploy", host_id: null }] }));
    m.confirmRule.mockResolvedValue({});
    m.getApproval.mockResolvedValue({ ...request({ id: "a1", status: "executed" }), result: { status_code: 200, summary: { deployments: [{ host_id: "h1", host_name: "fw-a", status: "success", revert_deadline: null }] } } });
    open(detail({ id: "a1" }));
    fireEvent.click(approveButton());
    await screen.findByText("approvals.result.windowOpen");
    expect(screen.getByText(/approvals.result.revertIn/)).toHaveTextContent(/1:\d\d/);
    fireEvent.click(screen.getByRole("button", { name: "approvals.result.confirmNow" }));
    await waitFor(() => expect(m.confirmRule).toHaveBeenCalledWith("r7"));
    // RV15a H1: "confirmed" is what the server says after the call, not a flag set by the click
    await waitFor(() => expect(m.getApproval).toHaveBeenCalled());
    await waitFor(() => expect(screen.queryByRole("button", { name: "approvals.result.confirmNow" })).toBeNull());
    expect(screen.queryByText("approvals.result.windowOpen")).toBeNull();
  });

  it("H1: after 'Confirm now' the result is read again, and a window that ran out in between shows 'taken back', never a green 'confirmed'", async () => {
    m.approveApproval.mockResolvedValue(executed({ summary: { deployments: [pending()] } }, { id: "a1", items: [{ object_kind: "rule", object_id: "r7", action: "deploy", host_id: null }] }));
    m.confirmRule.mockResolvedValue({});      // the server answers 200 even for a window that has run out
    m.getApproval.mockResolvedValue({ ...request({ id: "a1", status: "executed" }), result: { status_code: 200, summary: { deployments: [{ host_id: "h1", host_name: "fw-a", status: "reverted", revert_deadline: null }] } } });
    open(detail({ id: "a1" }));
    fireEvent.click(approveButton());
    fireEvent.click(await screen.findByRole("button", { name: "approvals.result.confirmNow" }));
    await waitFor(() => expect(m.getApproval).toHaveBeenCalled());
    await screen.findByText("reverted");      // the label of the status comes from the server's answer (the mock t returns the key)
    expect(screen.queryByText("approvals.result.confirmed")).toBeNull();
    expect(screen.queryByRole("button", { name: "approvals.result.confirmNow" })).toBeNull();
  });

  it("H1: at 0:00 the button is gone and the dialog says the window ran out (the server takes the change back)", async () => {
    const expired = { host_id: "h1", host_name: "fw-a", status: "pending", revert_deadline: new Date(Date.now() - 1000).toISOString() };
    m.approveApproval.mockResolvedValue(executed({ summary: { deployments: [expired] } }, { items: [{ object_kind: "rule", object_id: "r7", action: "deploy", host_id: null }] }));
    open(detail({ id: "a1" }));
    fireEvent.click(approveButton());
    await screen.findByText("approvals.result.windowRanOut");
    expect(screen.queryByRole("button", { name: "approvals.result.confirmNow" })).toBeNull();
    expect(screen.getByText("approvals.result.status.ranOut")).toBeInTheDocument();
  });

  it("H1: while a firewall is pending the dialog reads the result again every 5 seconds", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      m.approveApproval.mockResolvedValue(executed({ summary: { deployments: [pending(30)] } }, { id: "a1" }));
      m.getApproval.mockResolvedValue({ ...request({ id: "a1", status: "executed" }), result: { status_code: 200, summary: { deployments: [pending(30)] } } });
      open(detail({ id: "a1" }));
      fireEvent.click(approveButton());
      await screen.findByText("approvals.result.windowOpen");
      expect(m.getApproval).not.toHaveBeenCalled();
      await act(async () => { await vi.advanceTimersByTimeAsync(5100); });
      expect(m.getApproval).toHaveBeenCalledTimes(1);
      await act(async () => { await vi.advanceTimersByTimeAsync(5100); });
      expect(m.getApproval).toHaveBeenCalledTimes(2);
    } finally { vi.useRealTimers(); }
  });

  it("a firewall that refused the change is not announced as a success: warning banner and the reason of the firewall (V-03)", async () => {
    m.approveApproval.mockResolvedValue(executed({ summary: { deployments: [{ host_id: "h1", host_name: "fw-a", status: "error", message: "source is not valid" }] } }));
    open(detail({ id: "a1" }));
    fireEvent.click(approveButton());
    await screen.findByText("approvals.result.executedWithError");
    expect(screen.queryByText("approvals.result.executed")).toBeNull();
    expect(screen.getByText("source is not valid")).toBeInTheDocument();
  });

  it("a kind without a confirm call says where to confirm instead of offering a button that cannot work", async () => {
    m.approveApproval.mockResolvedValue({ request: request({ status: "executed", route_key: "certificates.push", items: [{ object_kind: "certificate", object_id: "c1", action: "push", host_id: null }] }), result: { status_code: 200, summary: { deployments: [pending()] } } });
    open(detail({ id: "c1", route_key: "certificates.push" }));
    fireEvent.click(approveButton());
    await screen.findByText("approvals.result.confirmElsewhere");
    expect(screen.queryByRole("button", { name: "approvals.result.confirmNow" })).toBeNull();
  });

  it("a failed confirmation is reported and the button stays", async () => {
    m.approveApproval.mockResolvedValue(executed({ summary: { deployments: [pending()] } }, { items: [{ object_kind: "rule", object_id: "r7", action: "deploy", host_id: null }] }));
    m.confirmRule.mockRejectedValue(new ApiError(409, "x", "SOMETHING"));
    open(detail({ id: "a1" }));
    fireEvent.click(approveButton());
    fireEvent.click(await screen.findByRole("button", { name: "approvals.result.confirmNow" }));
    expect(await screen.findByText("err:SOMETHING")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "approvals.result.confirmNow" })).toBeEnabled();
  });

  it("a roll-out that failed says so with the error of the endpoint", async () => {
    m.approveApproval.mockResolvedValue({ request: request({ status: "failed" }), result: { status_code: 502, error: { code: "HOST_REQUEST_FAILED" } } });
    open(detail({ id: "a1" }));
    fireEvent.click(approveButton());
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("approvals.result.failed");
    expect(alert).toHaveTextContent("err:HOST_REQUEST_FAILED");
    expect(screen.queryByText("approvals.result.executed")).toBeNull();
  });
});

describe("the server says no", () => {
  it("a refusal keeps the dialog open with the reason, tells the page to reload, and lets the approver try again", async () => {
    m.approveApproval.mockRejectedValueOnce(new ApiError(409, "x", "OPEN_HOST_MAINTENANCE_BLOCKS_DEPLOY", { host: "fw-a" })).mockResolvedValueOnce(executed());
    const { onDecided } = open(detail({ id: "a1" }));
    fireEvent.click(approveButton());
    expect(await screen.findByRole("alert")).toHaveTextContent("err:OPEN_HOST_MAINTENANCE_BLOCKS_DEPLOY");
    expect(onDecided).toHaveBeenCalled();
    fireEvent.click(approveButton());
    await screen.findByText("approvals.result.executed");
  });

  it("an outdated request says so in the dialog", () => {
    open(detail({ id: "a1", stale: true }));
    expect(screen.getByText("approvals.decide.staleNote")).toBeInTheDocument();
  });

  it("the hierarchy hint lists the firewalls whose order is enforced too", () => {
    open(detail({ id: "a1", hierarchy_order: { h1: { lan: ["u1", "u2"] }, h2: {} } }));
    const hint = screen.getByTestId("hierarchy-hint");
    expect(within(hint).getAllByRole("listitem")).toHaveLength(1);
    expect(hint).toHaveTextContent("fw-a");
    expect(hint).toHaveTextContent("lan");
  });
});

describe("which check and which confirmation belong to a request", () => {
  const d = (route_key: string, items: ApprovalDetail["items"], extra: Partial<ApprovalDetail> = {}) => detail({ route_key, items, ...extra });
  const item = (object_kind: string, object_id: string | null, action = "deploy", host_id: string | null = null) => ({ object_kind, object_id, action, host_id });

  it("guardFor: the kinds with a read-only check, their texts and strictness", () => {
    expect(guardFor(d("rules.deploy", [item("rule", "r1")]))).toMatchObject({ kind: "rule", strict: false });
    expect(guardFor(d("rules.delete", [item("rule", "r1", "delete")]))).toMatchObject({ kind: "removal", strict: true });
    expect(guardFor(d("aliases.remove", [item("alias", "a1", "remove", "h1")]))).toMatchObject({ kind: "removal", strict: true });
    expect(guardFor(d("port_forward.deploy", [item("port_forward", "p1")]))).toMatchObject({ kind: "nat" });
    expect(guardFor(d("wireguard.deploy", [item("wireguard", "w1")]))).toMatchObject({ kind: "vpn", strict: true });
    expect(guardFor(d("rules.bulk_deploy", [item("rule", "r1"), item("rule", "r2")]))?.ruleIds).toEqual(["r1", "r2"]);
    expect(guardFor(d("order.move", [item("rule_order", null, "move", "h1")], { call_body: { rule_uuid: "u1", before_uuid: "u2" } }))).toMatchObject({ kind: "move" });
  });

  it("guardFor: kinds without a check, or without what the check needs, get none", () => {
    expect(guardFor(d("certificates.push", [item("certificate", "c1", "push")]))).toBeNull();
    expect(guardFor(d("network.execute", [item("network", null, "execute", "h1")]))).toBeNull();
    expect(guardFor(d("outbound_nat.deploy", [item("outbound_nat", "o1")]))).toBeNull();
    expect(guardFor(d("hierarchy.reassert", [item("hierarchy_group", "g1", "reassert")]))).toBeNull();
    expect(guardFor(d("rules.deploy", []))).toBeNull();
    expect(guardFor(d("order.move", [item("rule_order", null, "move", "h1")], { call_body: {} }))).toBeNull();
  });

  it("confirmCall: only where a window of the automatic revert exists", async () => {
    m.confirmAlias.mockResolvedValue({}); m.confirmOrder.mockResolvedValue([]); m.bulkConfirmRules.mockResolvedValue({});
    await confirmCall(request({ route_key: "aliases.deploy", items: [item("alias", "a1")] }))!();
    expect(m.confirmAlias).toHaveBeenCalledWith("a1");
    await confirmCall(request({ route_key: "order.move", items: [item("rule_order", null, "move", "h1")] }))!();
    expect(m.confirmOrder).toHaveBeenCalledWith("h1");
    await confirmCall(request({ route_key: "rules.bulk_deploy", items: [item("rule", "r1"), item("rule", "r2")] }))!();
    expect(m.bulkConfirmRules).toHaveBeenCalledWith(["r1", "r2"]);
    for (const key of ["ipsec.deploy", "openvpn.deploy", "wireguard.deploy", "certificates.push", "network.execute", "hierarchy.reassert", "acme_requests.sign"]) {
      expect(confirmCall(request({ route_key: key, items: [item("x", "id1", "deploy", "h1")] }))).toBeNull();
    }
  });
});
