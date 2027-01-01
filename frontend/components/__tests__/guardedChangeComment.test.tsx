import { configure, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// A guarded rule deploy is a rule deploy: the same comment field and duty as the normal one (R4). In the rule review one field serves
// both buttons; the per-firewall dialog has its own, filled with what was typed there.
configure({ asyncUtilTimeout: 5000 });
vi.setConfig({ testTimeout: 20000 });
const s = vi.hoisted(() => ({ required: true, start: vi.fn(), rollout: vi.fn() }));
const hosts = vi.hoisted(() => ["h1", "h2"].map((id) => ({ host_id: id, host_name: `fw-${id}`, action: "update", status: null, message: null, can_remove: false, can_retry_rollback: false, changes: [{ field: "description", before: "a", after: "b" }] })));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.reject(new Error("unknown")),        // rights unknown = nothing is locked
    previewRule: () => Promise.resolve({ token: "t".repeat(64), can_deploy: true, basis: "", warnings: [], hosts }),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: s.required }),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    listCategories: () => Promise.resolve([]),
    ruleManagementCheck: () => Promise.resolve({ risk: "none", hosts: [] }),
    ruleOverlap: () => Promise.resolve({ hosts: [] }),
    guardedChangeProfiles: () => Promise.resolve([{ id: "p1", host_id: "h1", name: "A", is_default: true }, { id: "p2", host_id: "h2", name: "B", is_default: true }]),
    guardedChangeCapability: () => Promise.resolve({ reachable: true, supported: true, problems: [] }),
    guardedChangeStartNotes: () => Promise.resolve({ notes: [] }),
    guardedChangeRuleChange: () => Promise.resolve({ change: { op: "add", rule: { action: "block" } }, deployment: null, normal_deploy_open: false, suggested_sequence: null }),
    guardedChangeStart: (...a: unknown[]) => { s.start(...a); return Promise.resolve({ id: "op1" }); },
    guardedChangeRolloutStart: (...a: unknown[]) => { s.rollout(...a); return Promise.resolve({ id: "ro1" }); },
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});
vi.mock("@/lib/guardedChangeNav", () => ({ useGuardedChangeNav: () => ({ visible: true, enabled: true, experimental: false, loaded: true }) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));

import { GuardedDeployButton } from "@/components/guarded-change/GuardedDeploy";
import { RuleReview } from "@/components/RuleReview";
import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";
import type { Rule } from "@/lib/api";

const rule = { id: "r1", description: "Allow SSH", deployments: [] } as unknown as Rule;
const review = () => render(<RuleReview rule={rule} mode="preview" onClose={() => {}} onDeployed={() => {}} onChanged={() => {}} onRestore={() => {}} />);
const field = () => screen.getByPlaceholderText("rules.comment.placeholder") as HTMLTextAreaElement;

beforeEach(() => { s.required = true; s.start.mockReset(); s.rollout.mockReset(); forgetPermissions(); resetApprovalStore(); document.body.replaceChildren(); });

describe("the comment of a guarded rule deploy", () => {
  it("one field for the guarded and the normal deploy; mandatory for both; it goes with the rollout", async () => {
    review();
    const guarded = await screen.findByRole("button", { name: "guarded_change.guarded.allStartMany" });
    await screen.findByText("rules.comment.needed");
    expect(screen.getAllByPlaceholderText("rules.comment.placeholder")).toHaveLength(1);
    await screen.findAllByText(/guarded_change.guarded.hostReady/);
    expect(guarded).toBeDisabled();
    expect(screen.getByRole("button", { name: "guarded_change.guarded.deployWithout" })).toBeDisabled();
    fireEvent.change(field(), { target: { value: "  ticket 7 " } });
    await waitFor(() => expect(guarded).not.toBeDisabled());
    fireEvent.click(guarded);
    await waitFor(() => expect(s.rollout).toHaveBeenCalled());
    const body = s.rollout.mock.calls[0][0] as { comment?: string; steps: object[] };
    expect(body.comment).toBe("ticket 7");
    expect(body.steps.every((step) => !("comment" in step))).toBe(true);
  });

  it("optional: nothing is sent when empty", async () => {
    s.required = false;
    review();
    const guarded = await screen.findByRole("button", { name: "guarded_change.guarded.allStartMany" });
    await waitFor(() => expect(guarded).not.toBeDisabled());
    fireEvent.click(guarded);
    await waitFor(() => expect(s.rollout).toHaveBeenCalled());
    expect("comment" in (s.rollout.mock.calls[0][0] as object)).toBe(false);
  });

  it("the dialog of one firewall: mandatory there too, and sent", async () => {
    render(<GuardedDeployButton ruleId="r1" hostId="h1" hostName="fw-h1" />);
    fireEvent.click(await screen.findByRole("button", { name: "guarded_change.guarded.button" }));
    const dialog = await screen.findByRole("dialog");
    const start = await within(dialog).findByRole("button", { name: "guarded_change.guarded.start" });
    await within(dialog).findByText("rules.comment.needed");
    expect(start).toBeDisabled();
    fireEvent.change(field(), { target: { value: "ticket 8" } });
    await waitFor(() => expect(start).not.toBeDisabled());
    fireEvent.click(start);
    await waitFor(() => expect(s.start).toHaveBeenCalled());
    expect((s.start.mock.calls[0][1] as { comment?: string }).comment).toBe("ticket 8");
  });

  it("the dialog starts with what was typed in the review", async () => {
    render(<GuardedDeployButton ruleId="r1" hostId="h1" hostName="fw-h1" initialComment="from the review" />);
    fireEvent.click(await screen.findByRole("button", { name: "guarded_change.guarded.button" }));
    await screen.findByRole("dialog");
    await waitFor(() => expect(field().value).toBe("from the review"));
  });
});
