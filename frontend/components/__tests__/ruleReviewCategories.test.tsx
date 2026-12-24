import { configure, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

configure({ asyncUtilTimeout: 1500 });

let held: string[];
let previewAnswer: Record<string, unknown>;
const hosts = (changes: unknown[]) => [{ host_id: "h1", host_name: "fw-a", action: "update", status: null, message: null, can_remove: false, can_retry_rollback: false, changes }];

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: false }),
    previewRule: () => Promise.resolve(previewAnswer),
    listCategories: () => Promise.resolve([{ id: "c1", name: "Web", color: "3366ff" }, { id: "c2", name: "Admin", color: "" }]),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    ruleManagementCheck: () => Promise.resolve({ level: "ok", findings: [] }),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));

import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";
import { RuleReview } from "@/components/RuleReview";
import type { Rule } from "@/lib/api";

const rule = { id: "r1", description: "Allow SSH", deployments: [] } as unknown as Rule;
const open = () => render(<RuleReview rule={rule} mode="preview" onClose={() => {}} onDeployed={() => {}} onChanged={() => {}} onRestore={() => {}} />);

beforeEach(() => {
  forgetPermissions(); resetApprovalStore();
  held = ["policy.read", "policy.write", "policy.deploy"];
});

describe("RuleReview with categories", () => {
  it("shows the names of the categories, not the central ids, in the change table", async () => {
    previewAnswer = { token: "t".repeat(64), can_deploy: true, basis: "", warnings: [], category_blocks: [], hosts: hosts([{ field: "categories", before: "c2", after: "c1,c2" }]) };
    open();
    expect(await screen.findByText("Admin, Web")).toBeInTheDocument();
    expect(screen.getByText("Admin")).toBeInTheDocument();
  });

  it("names a category that is not on the firewall yet and does not offer the deploy button", async () => {
    previewAnswer = {
      token: "t".repeat(64), can_deploy: false, basis: "", warnings: [],
      category_blocks: [{ code: "category_not_on_host", params: { name: "Web", hosts: "fw-a" } }],
      hosts: hosts([{ field: "categories", before: null, after: "c1" }]),
    };
    open();
    expect(await screen.findByRole("alert")).toHaveTextContent("network.blocks.category_not_on_host");
    expect(screen.queryByRole("button", { name: "review.deployNow" })).toBeNull();
  });

  it("a preview without the key looks as it did", async () => {
    previewAnswer = { token: "t".repeat(64), can_deploy: true, basis: "", warnings: [], hosts: hosts([{ field: "description", before: "a", after: "b" }]) };
    open();
    expect(await screen.findByText("b")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).toBeNull();
  });
});
