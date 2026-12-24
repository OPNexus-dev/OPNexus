import { configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

configure({ asyncUtilTimeout: 1500 });

let held: string[];
let approvalsOn = false;
let dutyAreas: string[] | undefined;
const deploy = vi.fn();
const plan = (over: Record<string, unknown> = {}) => ({
  token: "t".repeat(64), can_deploy: true,
  warnings: [{ code: "previous_error", params: {} }],
  hosts: [{ host_id: "h1", host_name: "fw-a", action: "create", status: null, message: null, can_remove: false, can_retry_rollback: false,
            changes: [{ field: "color", before: null, after: "3366ff" }] }], ...over,
});
const targetCheck = (blocks: unknown[] = [], warnings: unknown[] = []) => ({ hosts: [{ host_id: "h1", host_name: "fw-a", status: "ok", blocks, warnings }] });
let checkAnswer: () => Promise<unknown>;

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: false }),
    previewCategory: () => Promise.resolve(plan()),
    categoryTargetCheck: () => checkAnswer(),
    deployCategory: (...a: unknown[]) => deploy(...a),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    approvalSummary: () => Promise.resolve({ enabled: approvalsOn, areas: dutyAreas, mode: approvalsOn ? "all" : "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));

import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";
import { CategoryReview } from "@/components/CategoryReview";
import type { FirewallCategory } from "@/lib/api";

const category = { id: "c1", name: "Office", deployments: [] } as unknown as FirewallCategory;
const open = () => render(<CategoryReview category={category} mode="preview" onClose={() => {}} onDeployed={() => {}} onChanged={() => {}} onRestore={() => {}} />);

beforeEach(() => {
  forgetPermissions(); resetApprovalStore();
  held = ["policy.read", "policy.write", "policy.deploy"];
  approvalsOn = false; dutyAreas = undefined;
  deploy.mockReset(); deploy.mockResolvedValue({});
  checkAnswer = () => Promise.resolve(targetCheck());
});

describe("CategoryReview", () => {
  it("shows the findings of the preview as codes with their own texts", async () => {
    open();
    expect(await screen.findByText("categories.preview.previous_error")).toBeInTheDocument();
    expect(screen.getByText("review.actions.create")).toBeInTheDocument();
  });

  it("a category the firewall already has under the same name is shown as linked, not as Create (RV30)", async () => {
    checkAnswer = () => Promise.resolve(targetCheck([], [{ code: "category_will_link", params: { host: "fw-a", name: "Office" } }]));
    open();
    expect(await screen.findByText("review.actions.linked")).toBeInTheDocument();
    expect(screen.queryByText("review.actions.create")).toBeNull();
  });

  it("deploys with the token of the preview when approvals are off", async () => {
    open();
    const button = await screen.findByRole("button", { name: "review.deployNow" });
    await waitFor(() => expect(button).toBeEnabled());
    fireEvent.click(button);
    await waitFor(() => expect(deploy).toHaveBeenCalledWith("c1", "t".repeat(64)));
  });

  it("asks for an approval instead when the duty is on for the firewall", async () => {
    approvalsOn = true;
    held = [...held, "approvals.read"];
    open();
    expect(await screen.findByRole("button", { name: "approvals.requestButton" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "review.deployNow" })).toBeNull();
  });

  it("a duty for the accounts area alone does not turn the category button into a request (R1-6)", async () => {
    approvalsOn = true; dutyAreas = ["accounts"];
    held = [...held, "approvals.read"];
    open();
    const button = await screen.findByRole("button", { name: "review.deployNow" });
    expect(button).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "approvals.requestButton" })).toBeNull();
  });

  it("a duty for the policy area (rules, aliases, NAT) does ask for the category too", async () => {
    approvalsOn = true; dutyAreas = ["policy"];
    held = [...held, "approvals.read"];
    open();
    expect(await screen.findByRole("button", { name: "approvals.requestButton" })).toBeInTheDocument();
  });

  it("a firewall that only receives the HA sync item blocks the button and says why", async () => {
    checkAnswer = () => Promise.resolve(targetCheck([{ code: "category_ha_sync_receiver", params: { host: "fw-a", source: "fw-b" } }]));
    open();
    expect(await screen.findByText(/network\.blocks\.category_ha_sync_receiver/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "review.deployNow" })).toBeDisabled();
  });

  it("a category of the same name that is taken over is a warning and does not block", async () => {
    checkAnswer = () => Promise.resolve(targetCheck([], [{ code: "category_will_link", params: { host: "fw-a", name: "Office" } }]));
    open();
    expect(await screen.findByText(/network\.warnings\.category_will_link/)).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole("button", { name: "review.deployNow" })).toBeEnabled());
  });

  it("the roll-out waits for the target check, so the hint about a category of the same name is on the screen before the click", async () => {
    let answer!: (value: unknown) => void;
    checkAnswer = () => new Promise((resolve) => { answer = resolve; });
    open();
    const button = await screen.findByRole("button", { name: "review.deployNow" });
    expect(button).toBeDisabled();
    expect(screen.getByText("categories.checkingTargets")).toBeInTheDocument();
    answer(targetCheck([], [{ code: "category_will_link", params: { host: "fw-a", name: "Office" } }]));
    expect(await screen.findByText(/network\.warnings\.category_will_link/)).toBeInTheDocument();
    await waitFor(() => expect(button).toBeEnabled());
    expect(screen.queryByText("categories.checkingTargets")).toBeNull();
  });

  it("an unreadable target check shows nothing and does not block (the server decides)", async () => {
    checkAnswer = () => Promise.reject(new Error("down"));
    open();
    await waitFor(() => expect(screen.getByRole("button", { name: "review.deployNow" })).toBeEnabled());
  });

  it("without policy.deploy the button is disabled and carries the lock", async () => {
    held = ["policy.read", "policy.write"];
    open();
    const button = await screen.findByRole("button", { name: "review.deployNow" });
    await waitFor(() => expect(button).toBeDisabled());
    expect(await screen.findByRole("group", { name: "permissionLock.label" })).toBeInTheDocument();
  });
});
