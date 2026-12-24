import { act, configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";

configure({ asyncUtilTimeout: 5000 });

const mocks = vi.hoisted(() => ({
  requestApproval: vi.fn(),
  getGovernance: vi.fn(),
  approvalSummary: vi.fn(),
  listApprovals: vi.fn(),
}));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return { ...actual, api: { ...mocks } };
});
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));

import { ApiError, ApprovalRequest } from "@/lib/api";
import { ApprovalBadge, ApprovalProvider, ApprovalRequestDialog, useApproval } from "@/components/ApprovalRequestDialog";
import { ApprovalNeeded, resetApprovalStore } from "@/lib/approval";

const needed = (extra: Partial<ApprovalNeeded> = {}): ApprovalNeeded => ({
  hosts: "fw-a, fw-b", hostIds: ["h1", "h2"], routeKey: "rules.deploy", canRequest: true,
  call: { method: "POST", path: "/api/rules/r1/deploy", query: {}, body: { preview_token: "t".repeat(64) } }, ...extra,
});
const filed = (extra: Partial<ApprovalRequest> = {}): ApprovalRequest => ({
  id: "req-1", status: "open", route_key: "rules.deploy", summary: null, comment: "", requested_by_name: "op", requested_at: "2026-12-05T10:00:00Z",
  expires_at: "2026-12-08T10:00:00Z", host_ids: ["h1"], ...extra,
});

beforeEach(() => {
  resetApprovalStore();
  mocks.requestApproval.mockReset().mockResolvedValue(filed());
  mocks.getGovernance.mockReset().mockResolvedValue({ operators_may_deploy: true, require_deploy_comment: false });
  mocks.approvalSummary.mockReset().mockResolvedValue({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 });
  mocks.listApprovals.mockReset().mockResolvedValue([]);
  setViewport(1024);
});

// The title bar has its own close button; the one with the text is the last one.
const closeButton = () => screen.getAllByRole("button", { name: "common.close" }).at(-1)!;
const textarea = () => screen.getByRole("textbox") as HTMLTextAreaElement;

describe("ApprovalRequestDialog", () => {
  it("is a named dialog that names the firewalls, says who decides and keeps the call out of sight", () => {
    render(<ApprovalRequestDialog needed={needed({ call: { method: "POST", path: "/x", query: {}, body: { password: "s3cret-value", preview_token: "tok" } } })} onDone={() => {}} />);
    expect(screen.getByRole("dialog", { name: "approvals.request.title" })).toBeInTheDocument();
    expect(screen.getByText("approvals.request.intro")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "approvals.request.who" })).toBeInTheDocument();
    expect(screen.getByText("approvals.request.guardNote")).toBeInTheDocument();
    expect(document.body.textContent).not.toContain("s3cret-value");
    expect(document.body.textContent).not.toContain("tok");
  });

  it("sits at the bottom edge as a sheet on a phone (the shared Modal does that for sheets)", () => {
    const { container } = render(<ApprovalRequestDialog needed={needed()} onDone={() => {}} />);
    expect((container.firstChild as HTMLElement).className).toContain("items-end");
  });

  it("files the refused call with the comment, once, and shows 'request filed' with the expiry and a link", async () => {
    const onDone = vi.fn();
    render(<ApprovalRequestDialog needed={needed()} onDone={onDone} />);
    fireEvent.change(textarea(), { target: { value: "  change window friday  " } });
    const send = screen.getByRole("button", { name: "approvals.request.submit" });
    fireEvent.click(send);
    fireEvent.click(send);   // a second click while the first is on its way
    expect(await screen.findByText("approvals.request.doneTitle")).toBeInTheDocument();
    expect(mocks.requestApproval).toHaveBeenCalledTimes(1);
    expect(mocks.requestApproval).toHaveBeenCalledWith(needed().call, "change window friday");
    expect(screen.getByText("approvals.request.expires")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "approvals.request.view" })).toHaveAttribute("href", "/approvals/req-1");
    fireEvent.click(closeButton());
    expect(onDone).toHaveBeenCalledWith(expect.objectContaining({ id: "req-1" }));
  });

  it("Ctrl+Enter sends, a plain Enter does not, and held down it still files one request", async () => {
    render(<ApprovalRequestDialog needed={needed()} onDone={() => {}} />);
    fireEvent.keyDown(textarea(), { key: "Enter" });
    expect(mocks.requestApproval).not.toHaveBeenCalled();
    fireEvent.keyDown(textarea(), { key: "Enter", ctrlKey: true });
    fireEvent.keyDown(textarea(), { key: "Enter", ctrlKey: true });
    fireEvent.keyDown(textarea(), { key: "Enter", metaKey: true });
    await screen.findByText("approvals.request.doneTitle");
    expect(mocks.requestApproval).toHaveBeenCalledTimes(1);
  });

  it("Escape closes without filing anything", () => {
    const onDone = vi.fn();
    render(<ApprovalRequestDialog needed={needed()} onDone={onDone} />);
    fireEvent.keyDown(window, { key: "Escape" });
    expect(onDone).toHaveBeenCalledWith(null);
    expect(mocks.requestApproval).not.toHaveBeenCalled();
  });

  it("keeps the focus inside: it starts in the comment field and Tab wraps around", () => {
    render(<ApprovalRequestDialog needed={needed()} onDone={() => {}} />);
    expect(textarea()).toHaveFocus();
    const last = screen.getByRole("button", { name: "approvals.request.submit" });
    last.focus();
    fireEvent.keyDown(document, { key: "Tab" });
    expect(screen.getByRole("button", { name: "common.close" })).toHaveFocus();
  });

  it("starts the comment from the one the rollout dialog already had", () => {
    render(<ApprovalRequestDialog needed={needed({ call: { method: "POST", path: "/x", query: {}, body: { comment: "ticket 4711" } } })} onDone={() => {}} />);
    expect(textarea().value).toBe("ticket 4711");
  });

  it("when the administrator made comments mandatory: no request without one", async () => {
    mocks.getGovernance.mockResolvedValue({ operators_may_deploy: true, require_deploy_comment: true });
    render(<ApprovalRequestDialog needed={needed()} onDone={() => {}} />);
    const send = screen.getByRole("button", { name: "approvals.request.submit" });
    await waitFor(() => expect(send).toBeDisabled());
    expect(screen.getByText("approvals.request.commentNeeded")).toBeInTheDocument();
    fireEvent.keyDown(textarea(), { key: "Enter", ctrlKey: true });
    expect(mocks.requestApproval).not.toHaveBeenCalled();
    fireEvent.change(textarea(), { target: { value: "because" } });
    await waitFor(() => expect(send).toBeEnabled());
  });

  it("shows what the server said when it refuses and lets the person try again", async () => {
    mocks.requestApproval.mockRejectedValueOnce(new ApiError(409, "already", "APPROVAL_ALREADY_OPEN", { id: "req-0" }));
    render(<ApprovalRequestDialog needed={needed()} onDone={() => {}} />);
    fireEvent.click(screen.getByRole("button", { name: "approvals.request.submit" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("common.requestFailed");
    expect(screen.getByRole("link", { name: "approvals.request.openExisting" })).toHaveAttribute("href", "/approvals/req-0");
    fireEvent.click(screen.getByRole("button", { name: "approvals.request.submit" }));
    expect(await screen.findByText("approvals.request.doneTitle")).toBeInTheDocument();
    expect(mocks.requestApproval).toHaveBeenCalledTimes(2);
  });

  it("an account that may not ask gets the explanation and no way to send", () => {
    render(<ApprovalRequestDialog needed={needed({ canRequest: false })} onDone={() => {}} />);
    expect(screen.getByRole("alert")).toHaveTextContent("approvals.request.cannot");
    expect(screen.queryByRole("button", { name: "approvals.request.submit" })).toBeNull();
    expect(screen.queryByRole("textbox")).toBeNull();
    fireEvent.keyDown(window, { key: "Enter", ctrlKey: true });
    expect(mocks.requestApproval).not.toHaveBeenCalled();
  });

  it("does not close while the request is on its way", async () => {
    let finish: (r: ApprovalRequest) => void = () => {};
    mocks.requestApproval.mockReturnValue(new Promise<ApprovalRequest>((resolve) => { finish = resolve; }));
    const onDone = vi.fn();
    render(<ApprovalRequestDialog needed={needed()} onDone={onDone} />);
    fireEvent.click(screen.getByRole("button", { name: "approvals.request.submit" }));
    fireEvent.keyDown(window, { key: "Escape" });
    expect(onDone).not.toHaveBeenCalled();
    await act(async () => { finish(filed()); });
    expect(await screen.findByText("approvals.request.doneTitle")).toBeInTheDocument();
  });
});

describe("ApprovalProvider and useApproval", () => {
  function Probe({ run }: { run: () => Promise<unknown> }) {
    const approval = useApproval();
    return <button onClick={() => { void approval.guard(run).then((out) => { (window as unknown as { __out: unknown[] }).__out.push(out); }).catch((e) => { (window as unknown as { __out: unknown[] }).__out.push(e); }); }}>go</button>;
  }
  const refusal = () => Object.assign(new ApiError(409, "x", "APPROVAL_REQUIRED", { hosts: "fw-a" }), { call: needed().call });
  const outs = () => (window as unknown as { __out: unknown[] }).__out;
  beforeEach(() => { (window as unknown as { __out: unknown[] }).__out = []; });

  it("opens one dialog per refusal even when the button is clicked again meanwhile; the caller learns what was filed", async () => {
    const run = vi.fn(() => Promise.reject(refusal()));
    render(<ApprovalProvider><Probe run={run} /></ApprovalProvider>);
    fireEvent.click(screen.getByText("go"));
    fireEvent.click(screen.getByText("go"));
    await screen.findByRole("dialog");
    expect(screen.getAllByRole("dialog")).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "approvals.request.submit" }));
    await screen.findByText("approvals.request.doneTitle");
    fireEvent.click(closeButton());
    await waitFor(() => expect(outs()).toHaveLength(2));
    expect(outs()).toEqual([{ pending: true, request: expect.objectContaining({ id: "req-1" }) }, { pending: true, request: expect.objectContaining({ id: "req-1" }) }]);
    expect(run).toHaveBeenCalledTimes(2);       // the two clicks ran; no third call after the approval was filed
    expect(mocks.requestApproval).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("cancelling answers with nothing filed and lets the next refusal open a new dialog", async () => {
    render(<ApprovalProvider><Probe run={() => Promise.reject(refusal())} /></ApprovalProvider>);
    fireEvent.click(screen.getByText("go"));
    await screen.findByRole("dialog");
    fireEvent.click(screen.getByRole("button", { name: "common.cancel" }));
    await waitFor(() => expect(outs()).toEqual([{ pending: true, request: null }]));
    fireEvent.click(screen.getByText("go"));
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
  });

  it("without the provider a refusal stays an ordinary error", async () => {
    render(<Probe run={() => Promise.reject(refusal())} />);
    fireEvent.click(screen.getByText("go"));
    await waitFor(() => expect(outs()).toHaveLength(1));
    expect(outs()[0]).toBeInstanceOf(ApiError);
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});

describe("ApprovalBadge", () => {
  const withOpen = () => {
    mocks.approvalSummary.mockResolvedValue({ enabled: true, mode: "all", applies_to: "everyone", exempt: false, host_ids: [], open: 1, waiting_for_me: 0, mine_open: 1 });
    mocks.listApprovals.mockResolvedValue([filed({ items: [{ object_kind: "alias", object_id: "a1", action: "deploy", host_id: null }] })]);
  };

  it("shows 'request open' with a link to the request at the object that has one, and the edit hint when asked", async () => {
    withOpen();
    render(<ApprovalBadge kind="alias" id="a1" hint />);
    expect(await screen.findByText("approvals.badge.open")).toBeInTheDocument();
    expect(screen.getByRole("link")).toHaveAttribute("href", "/approvals/req-1");
    expect(screen.getByText("approvals.badge.editHint")).toBeInTheDocument();
  });

  it("is nothing at another object, for another kind, and when the duty is off", async () => {
    withOpen();
    const { container, rerender, unmount } = render(<ApprovalBadge kind="alias" id="a2" />);
    await waitFor(() => expect(mocks.listApprovals).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
    rerender(<ApprovalBadge kind="rule" id="a1" />);
    expect(container).toBeEmptyDOMElement();
    // the duty switched off (a server that still counts open requests): nothing is shown and the list is not even asked for
    unmount();
    resetApprovalStore();
    mocks.approvalSummary.mockClear();
    mocks.approvalSummary.mockResolvedValue({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 1, waiting_for_me: 0, mine_open: 0 });
    mocks.listApprovals.mockClear();
    const again = render(<ApprovalBadge kind="alias" id="a1" />);
    await waitFor(() => expect(mocks.approvalSummary).toHaveBeenCalledTimes(1));
    await new Promise((r) => setTimeout(r, 30));
    expect(again.container).toBeEmptyDOMElement();
    expect(mocks.listApprovals).not.toHaveBeenCalled();
  });
});
