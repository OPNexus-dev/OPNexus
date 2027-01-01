import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi, type Mock } from "vitest";

const host = (name: string, risk: string, sure = true) => ({ host_id: `id-${name}`, host_name: name, status: "ok", risk, opnexus_address_known: true, findings: risk === "blocks" ? [{ who: "opnexus", port: 443, interface: "lan", verdict: "block", sure }] : [] });
const check = (risk: string, names = ["fw-a"]) => ({ risk, hosts: names.map((n) => host(n, risk)) });

let single: Mock<(id: string) => Promise<unknown>>;
let together: Mock<(ids: string[]) => Promise<unknown>>;
let previewRule: Mock<(id: string) => Promise<unknown>>;
let bulkDeploy: Mock<(...args: unknown[]) => unknown>;
let singleByRule: Record<string, ReturnType<typeof check>>;
vi.mock("@/lib/api", () => ({
  api: {
    ruleManagementCheck: (id: string) => single(id),
    bulkManagementCheck: (ids: string[]) => together(ids),
    previewRule: (id: string) => previewRule(id),
    ruleOverlap: () => Promise.resolve({ hosts: [] }),
    bulkDeployRules: (...a: unknown[]) => bulkDeploy(...a),
    bulkConfirmRules: () => Promise.resolve({ confirmed: 0 }),
    governance: () => Promise.resolve({ require_deploy_comment: false }),
    getGovernance: () => Promise.resolve({ require_deploy_comment: false }),
  },
}));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/OverlapHint", () => ({ OverlapHint: () => null }));
vi.mock("@/components/DeployCommentField", () => ({ DeployCommentField: () => null, useDeployCommentRequired: () => false }));

import { ManagementGuardHint } from "@/components/ManagementGuardHint";
import { BulkDeployModal } from "@/components/BulkDeployModal";
import type { Rule } from "@/lib/api";

beforeEach(() => {
  singleByRule = {};
  single = vi.fn((id: string) => Promise.resolve(singleByRule[id] ?? check("none")));
  together = vi.fn(() => Promise.resolve(check("none")));
  previewRule = vi.fn((id: string) => Promise.resolve({ token: `token-${id}`, can_deploy: true, warnings: [], hosts: [{ host_id: "h1", host_name: "fw-a", action: "create", changes: [] }] }));
  bulkDeploy = vi.fn(() => Promise.resolve({ results: [], deployed: 0, attention: 0, failed: 0, skipped: 0 }));
});

describe("ManagementGuardHint", () => {
  it("asks about one rule and shows the warning with the acknowledgement for a sure finding", async () => {
    single = vi.fn(() => Promise.resolve(check("blocks")));
    const onChange = vi.fn();
    render(<ManagementGuardHint ruleId="r1" onChange={onChange} />);
    expect(await screen.findByText("rules.management.blocks")).toBeInTheDocument();
    expect(single).toHaveBeenCalledWith("r1");
    expect(together).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("checkbox"));
    await waitFor(() => expect(onChange).toHaveBeenLastCalledWith({ risk: "blocks", acknowledged: true, required: true }));
  });

  it("asks about several rules together and says it is the combination", async () => {
    together = vi.fn(() => Promise.resolve(check("blocks")));
    render(<ManagementGuardHint ruleIds={["r1", "r2"]} />);
    expect(await screen.findByText("rules.management.blocksTogether")).toBeInTheDocument();
    expect(together).toHaveBeenCalledWith(["r1", "r2"]);
    expect(single).not.toHaveBeenCalled();
  });

  it("shows nothing when there is no problem and only a note when it is unclear", async () => {
    const { container, rerender } = render(<ManagementGuardHint ruleIds={["r1", "r2"]} compact />);
    await waitFor(() => expect(together).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
    together = vi.fn(() => Promise.resolve(check("unknown")));
    rerender(<ManagementGuardHint ruleIds={["r3", "r4"]} compact />);
    expect(await screen.findByText("rules.management.unknown")).toBeInTheDocument();
    expect(screen.queryByRole("checkbox")).toBeNull();
  });

  it("shows nothing when the check cannot be read", async () => {
    together = vi.fn(() => Promise.reject(new Error("down")));
    const { container } = render(<ManagementGuardHint ruleIds={["r1", "r2"]} compact />);
    await waitFor(() => expect(together).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
  });
});

const rule = (id: string): Rule => ({ id, description: `Rule ${id}`, deployments: [] }) as unknown as Rule;

async function opened(ids: string[]) {
  render(<BulkDeployModal rules={ids.map(rule)} onClose={() => {}} onDone={() => {}} />);
  await waitFor(() => expect(previewRule).toHaveBeenCalledTimes(ids.length));
}
const deployButton = () => screen.getByRole("button", { name: /rules\.bulk\.deploy/ });

describe("Bulk deploy dialog and the combined management check (R12)", () => {
  it("asks about the combination when two or more rules can be deployed", async () => {
    await opened(["a", "b"]);
    await waitFor(() => expect(together).toHaveBeenCalledWith(["a", "b"]));
  });

  it("does not ask for a single rule: the single check says it all", async () => {
    await opened(["a"]);
    await waitFor(() => expect(single).toHaveBeenCalledWith("a"));
    expect(together).not.toHaveBeenCalled();
  });

  it("holds the deploy back until the combined warning is acknowledged, then acknowledges every rule", async () => {
    together = vi.fn(() => Promise.resolve(check("blocks")));
    await opened(["a", "b"]);
    expect(await screen.findByText("rules.management.blocksTogether")).toBeInTheDocument();
    await waitFor(() => expect(deployButton()).toBeDisabled());
    fireEvent.click(screen.getByRole("checkbox"));
    await waitFor(() => expect(deployButton()).toBeEnabled());
    fireEvent.click(deployButton());
    await waitFor(() => expect(bulkDeploy).toHaveBeenCalled());
    const items = bulkDeploy.mock.calls[0][0] as { rule_id: string; acknowledge_management_risk: boolean }[];
    expect(items.map((i) => [i.rule_id, i.acknowledge_management_risk])).toEqual([["a", true], ["b", true]]);
  });

  it("does not show the combined warning on top of a single rule that was flagged already", async () => {
    singleByRule = { a: check("blocks") };
    together = vi.fn(() => Promise.resolve(check("blocks")));
    await opened(["a", "b"]);
    expect(await screen.findByText("rules.management.blocks")).toBeInTheDocument();
    // the single answer and the combined answer arrive together; the combined one is taken away as soon as the single one is known
    await waitFor(() => expect(screen.queryByText("rules.management.blocksTogether")).toBeNull());
    expect(screen.getAllByRole("checkbox")).toHaveLength(1);
  });

  it("sends no acknowledgement when nothing was flagged", async () => {
    await opened(["a", "b"]);
    await waitFor(() => expect(deployButton()).toBeEnabled());
    fireEvent.click(deployButton());
    await waitFor(() => expect(bulkDeploy).toHaveBeenCalled());
    const items = bulkDeploy.mock.calls[0][0] as { acknowledge_management_risk: boolean }[];
    expect(items.every((i) => i.acknowledge_management_risk === false)).toBe(true);
  });
});

describe("Bulk deploy dialog: a rule that is already in sync (RV18a, O2)", () => {
  it("gets the calm badge 'in sync', not the one of a rule that cannot be rolled out", async () => {
    previewRule = vi.fn((id: string) => Promise.resolve({ token: `token-${id}`, can_deploy: false, warnings: [], hosts: [{ host_id: "h1", host_name: "fw-a", action: "unchanged", changes: [] }] }));
    render(<BulkDeployModal rules={[rule("a")]} onClose={() => {}} onDone={() => {}} />);
    expect(await screen.findByText("rules.bulk.inSync")).toBeInTheDocument();
    expect(screen.getByText("rules.bulk.noChange")).toBeInTheDocument();
    expect(screen.queryByText("rules.bulk.notDeployable")).toBeNull();
  });

  it("a rule that is blocked (with a warning) keeps the 'not rolled out' badge", async () => {
    previewRule = vi.fn((id: string) => Promise.resolve({ token: `token-${id}`, can_deploy: false, warnings: ["Kein Ziel"], hosts: [] }));
    render(<BulkDeployModal rules={[rule("a")]} onClose={() => {}} onDone={() => {}} />);
    expect(await screen.findByText("rules.bulk.notDeployable")).toBeInTheDocument();
    expect(screen.queryByText("rules.bulk.inSync")).toBeNull();
  });
});
