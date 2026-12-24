import { configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

configure({ asyncUtilTimeout: 1500 });

let held: string[];
let approvalsOn = false;
const deploy = vi.fn();
const plan = (over: Record<string, unknown> = {}) => ({
  token: "t".repeat(64), can_deploy: true,
  warnings: [{ code: "trackif_needs_pd", params: {} }],
  hosts: [{ host_id: "h1", host_name: "fw-a", action: "create", status: null, message: null, can_remove: false, can_retry_rollback: false,
            changes: [{ field: "source_net", before: null, after: "fd00:1234:5678::/48" }] }], ...over,
});
const targetCheck = (blocks: unknown[] = [], warnings: unknown[] = []) => ({ hosts: [{ host_id: "h1", host_name: "fw-a", status: "ok", blocks, warnings }] });
let checkAnswer: () => Promise<unknown>;

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: false }),
    previewNpt: () => Promise.resolve(plan()),
    nptTargetCheck: () => checkAnswer(),
    nptManagementCheck: () => Promise.resolve({ risk: "none", hosts: [] }),
    deployNpt: (...a: unknown[]) => deploy(...a),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    approvalSummary: () => Promise.resolve({ enabled: approvalsOn, mode: approvalsOn ? "all" : "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));

import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";
import { NptReview } from "@/components/NptReview";
import type { Npt } from "@/lib/api";

const rule = { id: "n1", description: "LAN prefix", deployments: [] } as unknown as Npt;
const open = () => render(<NptReview rule={rule} mode="preview" onClose={() => {}} onDeployed={() => {}} onChanged={() => {}} onRestore={() => {}} />);

beforeEach(() => {
  forgetPermissions(); resetApprovalStore();
  held = ["policy.read", "policy.write", "policy.deploy"];
  approvalsOn = false;
  deploy.mockReset(); deploy.mockResolvedValue({});
  checkAnswer = () => Promise.resolve(targetCheck());
});

describe("NptReview", () => {
  it("shows the findings of the preview as codes with their own texts", async () => {
    open();
    expect(await screen.findByText("nat.npt.preview.trackif_needs_pd")).toBeInTheDocument();
    expect(screen.getByText("nat.npt.action.create")).toBeInTheDocument();
  });

  it("deploys with the token of the preview when approvals are off", async () => {
    open();
    const button = await screen.findByRole("button", { name: "review.deployNow" });
    await waitFor(() => expect(button).toBeEnabled());
    fireEvent.click(button);
    await waitFor(() => expect(deploy).toHaveBeenCalledWith("n1", "t".repeat(64), false));
  });

  it("asks for an approval instead when the duty is on for the firewall", async () => {
    approvalsOn = true;
    held = [...held, "approvals.read"];
    open();
    expect(await screen.findByRole("button", { name: "approvals.requestButton" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "review.deployNow" })).toBeNull();
  });

  it("a block of the target check (a firewall that only receives the HA sync) disables the button and says why", async () => {
    checkAnswer = () => Promise.resolve(targetCheck([{ code: "npt_ha_sync_receiver", params: { host: "fw-a", source: "fw-b" } }]));
    open();
    expect(await screen.findByText(/network\.blocks\.npt_ha_sync_receiver/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "review.deployNow" })).toBeDisabled();
  });

  it("a warning of the target check is shown and does not block", async () => {
    checkAnswer = () => Promise.resolve(targetCheck([], [{ code: "npt_overlap", params: { host: "fw-a", other: "x", interface: "wan", prefix: "p" } }]));
    open();
    expect(await screen.findByText(/network\.warnings\.npt_overlap/)).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole("button", { name: "review.deployNow" })).toBeEnabled());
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
