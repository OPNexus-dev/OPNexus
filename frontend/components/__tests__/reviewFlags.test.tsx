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
    previewIpsecTunnel: () => Promise.resolve(previewAnswer),
    listCategories: () => Promise.resolve([{ id: "c1", name: "Web", color: "3366ff" }]),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    ruleManagementCheck: () => Promise.resolve({ level: "ok", findings: [] }),
    ipsecManagementCheck: () => Promise.resolve({ level: "ok", findings: [] }),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));

import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";
import { RuleReview } from "@/components/RuleReview";
import { IpsecTunnelReview } from "@/components/IpsecTunnelReview";
import type { IpsecTunnel, Rule } from "@/lib/api";

beforeEach(() => {
  forgetPermissions(); resetApprovalStore();
  held = ["policy.read", "policy.write", "policy.deploy", "vpn.read", "vpn.write", "vpn.deploy"];
});

// The test has no language provider: the texts are the keys, so "review.yes" is the word Yes (the words themselves are in lib/__tests__/reviewValue.test.ts).
describe("the change tables of the review dialogs show switches as Yes/No (RV12)", () => {
  it("rule review: Enabled and Log read Yes/No, the port stays a number and the categories keep their names", async () => {
    previewAnswer = {
      token: "t".repeat(64), can_deploy: true, basis: "", warnings: [], category_blocks: [],
      hosts: hosts([{ field: "enabled", before: "0", after: "1" }, { field: "log", before: "1", after: "0" }, { field: "quick", before: null, after: "1" },
        { field: "destination_port", before: "0", after: "1" }, { field: "categories", before: null, after: "c1" }]),
    };
    render(<RuleReview rule={{ id: "r1", description: "Allow SSH", deployments: [] } as unknown as Rule} mode="preview" onClose={() => {}} onDeployed={() => {}} onChanged={() => {}} onRestore={() => {}} />);
    expect(await screen.findByText("Web")).toBeInTheDocument();
    const row = (label: string) => screen.getByText(new RegExp(`^(fields\\.)?${label.replace(".", "\\.")}$`)).closest("tr") as HTMLElement;
    expect(row("enabled")).toHaveTextContent("review.no");
    expect(row("enabled")).toHaveTextContent("review.yes");
    expect(row("log")).toHaveTextContent("review.yes");
    expect(row("log")).toHaveTextContent("review.no");
    expect(row("quick")).toHaveTextContent("review.yes");
    expect(row("destination_port").textContent).toMatch(/0.*1/);          // a port is a number, even 0 and 1
    expect(row("destination_port").textContent).not.toMatch(/review\.(yes|no)/);
  });

  it("IPsec review: the switches of every part of the tunnel read Yes/No, the numbers stay", async () => {
    previewAnswer = {
      token: "t".repeat(64), can_deploy: true, warnings: [],
      hosts: hosts([{ field: "connection.enabled", before: "0", after: "1" }, { field: "child.enabled", before: null, after: "1" }, { field: "connection.version", before: "1", after: "2" }]),
    };
    render(<IpsecTunnelReview tunnel={{ id: "i1", name: "t", deployments: [] } as unknown as IpsecTunnel} mode="preview" onClose={() => {}} onDeployed={() => {}} onChanged={() => {}} onRestore={() => {}} />);
    expect(await screen.findByText("connection.version")).toBeInTheDocument();
    const row = (label: string) => screen.getByText(new RegExp(`^(fields\\.)?${label.replace(".", "\\.")}$`)).closest("tr") as HTMLElement;
    expect(row("connection.enabled").textContent).toMatch(/review\.no.*review\.yes/);
    expect(row("child.enabled")).toHaveTextContent("review.yes");
    expect(row("connection.version").textContent).toMatch(/1.*2/);
    expect(row("connection.version").textContent).not.toMatch(/review\.(yes|no)/);
  });
});
