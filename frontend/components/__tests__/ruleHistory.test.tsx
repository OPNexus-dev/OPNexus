import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi, type Mock } from "vitest";

let preview: Mock<(...args: unknown[]) => unknown>;
let operations: Mock<(...args: unknown[]) => unknown>;
const revision = { id: "rev1", created_at: "2026-11-20T10:00:00Z", note: "Entwurf gespeichert", snapshot: { description: "Web in", action: "pass", source_net: "any", destination_net: "lan", destination_port: "443" } };
const plan = (changes: { field: string; before: string | null; after: string }[], action = "update") => ({
  token: "t".repeat(64), basis: "", warnings: [], can_deploy: changes.length > 0,
  hosts: [{ host_id: "h1", host_name: "fw1", action, changes, message: null, can_remove: false, can_retry_rollback: false }],
});
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return { ...actual, api: {
    ruleRevisions: () => Promise.resolve([revision]),
    previewRule: (...a: unknown[]) => preview(...a),
    auditOperations: (...a: unknown[]) => operations(...a),
  } };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/guardedChangeNav", () => ({ useGuardedChangeNav: () => ({ visible: false, enabled: false, loaded: true }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/OverlapHint", () => ({ OverlapHint: () => null }));
vi.mock("@/components/ManagementGuardHint", async () => ({ ...(await vi.importActual<typeof import("@/components/ManagementGuardHint")>("@/components/ManagementGuardHint")), ManagementGuardHint: () => null }));
vi.mock("@/components/DeployCommentField", () => ({ DeployCommentField: () => null, useDeployCommentRequired: () => false }));

import { RuleReview } from "@/components/RuleReview";
import type { Rule } from "@/lib/api";

const rule = { id: "r1", description: "Web in", deployments: [] } as unknown as Rule;
const op = (id: string, over: Record<string, unknown> = {}) => ({ correlation_id: id, started_at: "2026-11-21T09:00:00Z", actor: "anna", action: "deploy", result: "success", comment: null, ...over });
const open = () => render(<RuleReview rule={rule} mode="history" onClose={() => {}} onDeployed={() => {}} onChanged={() => {}} onRestore={() => {}} />);

beforeEach(() => {
  preview = vi.fn(() => Promise.resolve(plan([{ field: "destination_port", before: "443", after: "8443" }])));
  operations = vi.fn(() => Promise.resolve({ total: 2, offset: 0, limit: 10, items: [op("a", { comment: "TICKET-7" }), op("b", { action: "edit", actor: "bert", result: "accepted" })] }));
});

describe("Rule history (R14)", () => {
  it("shows what the draft would change against what is deployed", async () => {
    open();
    expect(await screen.findByText("review.rule.draftVsDeployed")).toBeInTheDocument();
    expect(screen.getByText("443")).toBeInTheDocument();
    expect(screen.getByText("8443")).toBeInTheDocument();
    expect(screen.getByText("review.colDeployed")).toBeInTheDocument();
  });

  it("says so when the draft equals what is deployed", async () => {
    preview = vi.fn(() => Promise.resolve(plan([], "unchanged")));
    open();
    expect(await screen.findByText("review.rule.draftEqualsDeployed")).toBeInTheDocument();
  });

  it("lists what happened to this rule, asked for this rule only", async () => {
    open();
    expect(await screen.findByText("review.rule.auditTitle")).toBeInTheDocument();
    expect(screen.getByText(/TICKET-7/)).toBeInTheDocument();
    expect(screen.getByText(/bert/)).toBeInTheDocument();
    expect(operations).toHaveBeenCalledWith(expect.objectContaining({ kind: "rule", entity_id: "r1" }));
  });

  it("says when nothing is recorded", async () => {
    operations = vi.fn(() => Promise.resolve({ total: 0, offset: 0, limit: 10, items: [] }));
    open();
    expect(await screen.findByText("review.rule.auditNone")).toBeInTheDocument();
  });

  it("still lists the versions when the extras cannot be read", async () => {
    preview = vi.fn(() => Promise.reject(new Error("down")));
    operations = vi.fn(() => Promise.reject(new Error("down")));
    open();
    expect(await screen.findByText("review.version")).toBeInTheDocument();
    expect(screen.queryByText("review.rule.draftVsDeployed")).toBeNull();
    expect(screen.queryByText("review.rule.auditTitle")).toBeNull();
    await waitFor(() => expect(preview).toHaveBeenCalled());
  });
});
