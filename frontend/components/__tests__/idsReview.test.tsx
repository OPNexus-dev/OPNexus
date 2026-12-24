import { configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

configure({ asyncUtilTimeout: 1500 });

let held: string[];
let approvalsOn = false;
const deploy = vi.fn();
const plan = (over: Record<string, unknown> = {}) => ({
  token: "t".repeat(64), can_deploy: true, warnings: [{ code: "ips_mode", params: {} }],
  hosts: [{ host_id: "h1", host_name: "fw-a", action: "update", status: null, message: null, observe_state: null, can_remove: false, can_retry_rollback: false,
            changes: [{ field: "mode", before: "ids", after: "ips" }] }], ...over,
});
const targetCheck = (over: Record<string, unknown> = {}) => ({ hosts: [{ host_id: "h1", host_name: "fw-a", status: "ok", blocks: [], risks: [], warnings: [], ...over }] });
let checkAnswer: () => Promise<unknown>;

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: false }),
    previewIdsProfile: () => Promise.resolve(plan()),
    idsTargetCheck: () => checkAnswer(),
    deployIdsProfile: (...a: unknown[]) => deploy(...a),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    approvalSummary: () => Promise.resolve({ enabled: approvalsOn, mode: approvalsOn ? "all" : "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";
import { IdsReview } from "@/components/ids/IdsReview";
import type { IdsProfile } from "@/lib/api";

const profile = { id: "p1", name: "Edge IPS", mode: "ips", enabled: true, observe_seconds: 180, policies: [], user_rules: [], overrides: [], deployments: [] } as unknown as IdsProfile;
const open = () => render(<IdsReview profile={profile} onClose={() => {}} onChanged={() => {}} />);

beforeEach(() => {
  forgetPermissions(); resetApprovalStore();
  held = ["hosts.read", "ids.write", "ids.deploy"];
  approvalsOn = false;
  deploy.mockReset(); deploy.mockResolvedValue({});
  checkAnswer = () => Promise.resolve(targetCheck());
});

describe("IdsReview", () => {
  it("shows the findings of the preview and of the check as codes with their own texts", async () => {
    checkAnswer = () => Promise.resolve(targetCheck({ blocks: [{ code: "ids_forbidden", params: { host: "fw-a" } }], warnings: [{ code: "ids_undo_limits", params: { host: "fw-a" } }] }));
    open();
    expect(await screen.findByText("ids.preview.ips_mode")).toBeInTheDocument();
    expect(await screen.findByText(/network\.blocks\.ids_forbidden/)).toBeInTheDocument();
    expect(screen.getByText(/network\.warnings\.ids_undo_limits/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "review.deployNow" })).toBeDisabled();       // a block stops the rollout
  });

  it("rolls out to the chosen firewall with the token, nothing ticked and no name when the check shows no risk", async () => {
    open();
    const button = await screen.findByRole("button", { name: "review.deployNow" });
    await waitFor(() => expect(button).toBeEnabled());
    fireEvent.click(button);
    await waitFor(() => expect(deploy).toHaveBeenCalledWith("p1", { host_id: "h1", preview_token: "t".repeat(64), acknowledged_risks: [] }));
  });

  it("keeps the button shut until every risk is ticked", async () => {
    checkAnswer = () => Promise.resolve(targetCheck({ risks: [{ code: "ids_new_drop", params: { host: "fw-a" } }, { code: "ids_management_unclear", params: { host: "fw-a", reason: "x" } }] }));
    open();
    const button = await screen.findByRole("button", { name: "review.deployNow" });
    expect(await screen.findAllByRole("checkbox")).toHaveLength(2);
    expect(button).toBeDisabled();
    for (const box of screen.getAllByRole("checkbox")) fireEvent.click(box);
    await waitFor(() => expect(button).toBeEnabled());
    fireEvent.click(button);
    await waitFor(() => expect(deploy).toHaveBeenCalledWith("p1", expect.objectContaining({ acknowledged_risks: ["ids_new_drop", "ids_management_unclear"] })));
  });

  it("the switch to IPS is a step of its own: the profile name must be typed", async () => {
    checkAnswer = () => Promise.resolve(targetCheck({ risks: [{ code: "ids_mode_to_ips", params: { host: "fw-a" } }] }));
    open();
    const button = await screen.findByRole("button", { name: "review.deployNow" });
    expect(await screen.findByTestId("ids-ips-step")).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("checkbox"));
    expect(button).toBeDisabled();
    const input = screen.getByRole("textbox");
    fireEvent.change(input, { target: { value: "Edge" } });
    expect(button).toBeDisabled();
    expect(screen.getByText("ids.review.nameMismatch")).toBeInTheDocument();
    fireEvent.change(input, { target: { value: "Edge IPS" } });
    await waitFor(() => expect(button).toBeEnabled());
    fireEvent.click(button);
    await waitFor(() => expect(deploy).toHaveBeenCalledWith("p1", expect.objectContaining({ confirm_name: "Edge IPS", acknowledged_risks: ["ids_mode_to_ips"] })));
  });

  it("carries the lock with the missing permission when the account may not roll out", async () => {
    held = ["hosts.read", "ids.write"];
    open();
    expect(await screen.findByRole("group", { name: "permissionLock.label" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "review.deployNow" })).toBeDisabled();
  });

  it("asks for an approval instead when the duty is on for the area", async () => {
    approvalsOn = true;
    held = [...held, "approvals.read"];
    open();
    expect(await screen.findByRole("button", { name: "approvals.requestButton" })).toBeInTheDocument();
  });
});
