import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// Second lab acceptance of 1.48: nothing asks for "Keep" again after it was pressed (R5), the texts (R7), a take-over list that stays when reading it again
// fails (R8) and the refusal of a variable that the preview shows already (R4).
const s = vi.hoisted(() => ({ state: "awaiting_keep", stale: false, list: vi.fn(), adopt: vi.fn(), preview: {} as Record<string, unknown> }));
vi.mock("@/lib/api", async (original) => {
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, username: "x", role: "admin", permissions: ["policy.read", "policy.write", "policy.deploy"] }),
    guardedChangeRollouts: () => Promise.resolve([]),
    guardedChangeOperations: () => Promise.resolve([{ id: "op1", host_name: "fw1", state: s.state, level: "basic", deadline_at: null, outcome: null, holds_lock: false }]),
    // the firewall needs a moment to close the operation: that is the time in which the old sentence came back
    guardedChangeKeep: () => { if (!s.stale) s.state = "confirming"; return Promise.resolve({}); },
    guardedChangeAbort: () => { s.state = "aborting"; return Promise.resolve({}); },
    listUnmanagedObjects: (...a: unknown[]) => s.list(...a),
    adoptObject: (...a: unknown[]) => s.adopt(...a),
    previewRule: () => Promise.resolve(s.preview),
    previewPolicyHierarchyRule: () => Promise.resolve(s.preview),
    listCategories: () => Promise.resolve([]),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
  };
  return { ...(await original<typeof import("@/lib/api")>()), api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import { AdoptLinkChoice } from "@/components/AdoptLinkChoice";
import { AdoptObjectsModal } from "@/components/AdoptObjectsModal";
import { StartedNotice } from "@/components/guarded-change/StartedNotice";
import { PolicyHierarchyRuleReview } from "@/components/PolicyHierarchyRuleReview";
import { RuleReview } from "@/components/RuleReview";
import { describeAdoptItem } from "@/lib/adoptDescribe";
import type { Host, PolicyHierarchyRule, Rule } from "@/lib/api";

beforeEach(() => { s.stale = false; s.state = "awaiting_keep"; s.list.mockReset(); s.adopt.mockReset(); document.body.replaceChildren(); });

describe("after Keep or Undo", () => {
  it.each([["guarded_change.basic.keep", "guarded_change.guarded.keeping"], ["guarded_change.basic.undo", "guarded_change.guarded.undoing"]])("%s: no second request to keep", async (button, text) => {
    render(<StartedNotice opId="op1" basic text="with tests" />);
    fireEvent.click(await screen.findByRole("button", { name: button }));
    await waitFor(() => expect(screen.getByRole("status").textContent).toContain(text));
    expect(screen.getByRole("status").textContent).not.toContain("startedBasic");
  });
});

describe("after Keep, while the firewall still says it is waiting", () => {
  it("does not offer Keep a second time", async () => {
    s.stale = true;
    render(<StartedNotice opId="op1" basic text="with tests" />);
    fireEvent.click(await screen.findByRole("button", { name: "guarded_change.basic.keep" }));
    await waitFor(() => expect(screen.getByRole("status").textContent).toContain("guarded_change.guarded.keeping"));
    expect(screen.queryByRole("button", { name: "guarded_change.basic.keep" })).toBeNull();
  });
});

describe("texts", () => {
  it("a rule of the assistant says direction and action in words", () => {
    const t = (key: string) => ({ "review.value.direction.in": "Eingehend", "review.value.action.pass": "Erlauben" })[key] ?? key;
    expect(describeAdoptItem("rule", { interface_label: "LAN", direction: "in", action: "pass", protocol: "TCP", source_net: "any", destination_net: "any" }, t))
      .toContain("Eingehend · Erlauben");
  });

  it("an object that can be linked after a choice is not called 'not linked'", () => {
    render(<AdoptLinkChoice linkable={false} matches={[]} canAdoptNew={false} busy={false} anyBusy={false} onLink={() => {}} onAdoptNew={() => {}}
      similar={[{ id: "a", name: "Web", targets: [], diff: [{ field: "description", central: "a", live: "b" }], busy: false, choose: ["description"] }]} />);
    expect(screen.getByText("adopt.link.similarChoose")).toBeInTheDocument();
    expect(screen.queryByText("adopt.link.similar")).toBeNull();
  });
});

describe("take-over list", () => {
  const item = (uuid: string) => ({ uuid, title: `alias ${uuid}`, enabled: true, adoptable: true, bulk_adoptable: true, reasons: [], reason_details: {}, kept: [],
    info: {}, matches: [], similar: [], linkable: false, interface_roles: [], bulk_action: "new" });

  it("stays, without the object just taken over, when reading it again fails", async () => {
    s.list.mockResolvedValueOnce([item("u1"), item("u2")]).mockRejectedValue(new Error("offline"));
    s.adopt.mockResolvedValue({ id: "c1", kept: [] });
    render(<AdoptObjectsModal kind="aliases" hosts={[{ id: "h1", name: "fw-a", enabled: true }] as unknown as Host[]} onClose={() => {}} onAdopted={() => {}} />);
    fireEvent.click((await screen.findAllByRole("button", { name: "adopt.action" }))[0]);
    expect((await screen.findByRole("alert")).textContent).toContain("adopt.reloadFailed");
    expect(screen.getByText("alias u2")).toBeInTheDocument();
    expect(screen.queryByText("alias u1")).toBeNull();
  });
});

describe("rule preview", () => {
  it("shows what the deploy would refuse and offers no deploy", async () => {
    s.preview = { token: "t".repeat(64), can_deploy: false, basis: "", warnings: [], hosts: [],
      deploy_blocks: [{ code: "RULE_HYBRID_LITERAL", params: { host: "fw1", value: "10.0.0.1" } }] };
    render(<RuleReview rule={{ id: "r1", description: "Allow", deployments: [], source_net: "any", destination_net: "any", source_port: "", destination_port: "" } as unknown as Rule}
      mode="preview" onClose={() => {}} onDeployed={() => {}} onChanged={() => {}} onRestore={() => {}} />);
    expect(await screen.findByText("errors.RULE_HYBRID_LITERAL")).toBeInTheDocument();
  });
});

describe("rule preview of a rule that is blocked and unchanged", () => {
  const rule = { id: "r1", description: "Allow", deployments: [], source_net: "any", destination_net: "any", source_port: "", destination_port: "" };
  const host = { host_id: "h1", host_name: "fw1", action: "unchanged", changes: [], message: null, can_remove: false, can_retry_rollback: false, status: "success" };
  it.each([
    ["rule", () => <RuleReview rule={rule as unknown as Rule} mode="preview" onClose={() => {}} onDeployed={() => {}} onChanged={() => {}} onRestore={() => {}} />],
    ["hierarchy rule", () => <PolicyHierarchyRuleReview rule={rule as unknown as PolicyHierarchyRule} mode="preview" onClose={() => {}} onDeployed={() => {}} onChanged={() => {}} onRestore={() => {}} />],
  ])("%s: no green 'all in sync' next to the refusal", async (_name, view) => {
    s.preview = { token: "t".repeat(64), can_deploy: false, basis: "", warnings: [], hosts: [host],
      deploy_blocks: [{ code: "RULE_ICMP6_FAMILY", params: { host: "fw1" } }] };
    render(view());
    expect(await screen.findByText("errors.RULE_ICMP6_FAMILY")).toBeInTheDocument();
    expect(screen.queryByText("review.allInSync")).toBeNull();
  });
});
