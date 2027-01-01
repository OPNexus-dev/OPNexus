import { configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// The management warning of the rule review is about the roll-out WITHOUT Guarded Change (there the revert runs in OPNexus).
// With "Deploy guarded" on screen it says so and stands at that button; it is not taken away.
configure({ asyncUtilTimeout: 5000 });
vi.setConfig({ testTimeout: 20000 });
const s = vi.hoisted(() => ({ guarded: true, risk: "blocks" as "blocks" | "unknown" }));
const hosts = vi.hoisted(() => ["h1", "h2"].map((id) => ({ host_id: id, host_name: `fw-${id}`, action: "update", status: null, message: null, can_remove: false, can_retry_rollback: false, changes: [{ field: "description", before: "a", after: "b" }] })));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.reject(new Error("unknown")),
    previewRule: () => Promise.resolve({ token: "t".repeat(64), can_deploy: true, basis: "", warnings: [], hosts }),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    listCategories: () => Promise.resolve([]),
    ruleManagementCheck: () => Promise.resolve({ risk: s.risk, hosts: [{ host_id: "h2", host_name: "fw-h2", risk: s.risk, findings: [{ sure: s.risk === "blocks", who: "opnexus" }] }] }),
    ruleOverlap: () => Promise.resolve({ hosts: [] }),
    guardedChangeProfiles: () => Promise.resolve([{ id: "p1", host_id: "h1", name: "A", is_default: true }]),
    // fw-h2 has no plugin: it only gets the normal roll-out of the same run, so the warning about it must stay
    guardedChangeCapability: (h: string) => Promise.resolve(h === "h1" ? { reachable: true, supported: true, problems: [] } : { reachable: false, supported: false, problems: [] }),
    guardedChangeStartNotes: () => Promise.resolve({ notes: [] }),
    guardedChangeRuleChange: () => Promise.resolve({ change: { op: "add", rule: { action: "block" } }, deployment: null, normal_deploy_open: false, suggested_sequence: null }),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});
vi.mock("@/lib/guardedChangeNav", () => ({ useGuardedChangeNav: () => ({ visible: s.guarded, enabled: s.guarded, experimental: false, loaded: true }) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));

import { RuleReview } from "@/components/RuleReview";
import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";
import type { Rule } from "@/lib/api";

const rule = { id: "r1", description: "Allow SSH", deployments: [] } as unknown as Rule;
const review = () => render(<RuleReview rule={rule} mode="preview" onClose={() => {}} onDeployed={() => {}} onChanged={() => {}} onRestore={() => {}} />);
const after = (first: Element, second: Element) => !!(first.compareDocumentPosition(second) & Node.DOCUMENT_POSITION_FOLLOWING);
const SCOPE = "rules.management.normalOnly";

beforeEach(() => { s.guarded = true; s.risk = "blocks"; forgetPermissions(); resetApprovalStore(); document.body.replaceChildren(); });

describe("management warning next to Deploy guarded", () => {
  it("names the normal roll-out, stands at its button and its tick holds back only that button", async () => {
    review();
    const guarded = await screen.findByRole("button", { name: "guarded_change.guarded.allStart" });
    const warning = await screen.findByRole("alert");
    expect(warning.textContent).toContain(SCOPE);
    expect(warning.textContent).toContain("rules.management.blocks");
    const normal = screen.getByRole("button", { name: "guarded_change.guarded.deployWithout" });
    expect(after(screen.getByTestId("gc-guarded-all"), warning)).toBe(true);
    expect(after(warning, normal)).toBe(true);
    await waitFor(() => expect(guarded).not.toBeDisabled());
    expect(normal).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox"));
    expect(normal).not.toBeDisabled();
  });

  it("the note that it could not be checked names the normal roll-out too", async () => {
    s.risk = "unknown";
    review();
    const note = await screen.findByText("rules.management.unknown");
    expect(note.parentElement!.textContent).toContain(SCOPE);
    expect(after(screen.getByTestId("gc-guarded-all"), note)).toBe(true);
  });

  it("without Guarded Change the warning and the tick are as before", async () => {
    s.guarded = false;
    review();
    const warning = await screen.findByRole("alert");
    expect(warning.textContent).not.toContain(SCOPE);
    const normal = screen.getByRole("button", { name: "review.deployNow" });
    expect(normal).toBeDisabled();
    expect(after(warning, screen.getByText("fw-h1"))).toBe(true);
    fireEvent.click(screen.getByRole("checkbox"));
    expect(normal).not.toBeDisabled();
  });
});
