import { configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// R18 F1: every button that rolls something out. The server answers 409 APPROVAL_REQUIRED (a rollout to a firewall that needs an approval);
// the button then opens the request dialog instead of failing, the refused call is filed as a request, and the call is never made again.
configure({ asyncUtilTimeout: 5000 });

const mocks = vi.hoisted(() => ({
  refused: [] as { name: string; args: unknown[] }[],
  requestApproval: vi.fn(),
  toast: vi.fn(),
  summary: { enabled: true, mode: "all", applies_to: "everyone", exempt: false, host_ids: [] as string[], open: 0, waiting_for_me: 0, mine_open: 0 },
}));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const host = (id: string, name: string, extra: Record<string, unknown> = {}) => ({ host_id: id, host_name: name, action: "update", changes: [{ field: "descr", before: "old", after: "new" }], message: null, can_remove: false, can_retry_rollback: false, ...extra });
  const plan = () => ({ token: "t".repeat(64), basis: "basis", warnings: [], can_deploy: true, hosts: [host("h1", "fw-a"), host("h2", "fw-b", { action: "retained", can_remove: true })] });
  const ok = () => Promise.resolve({ risk: "none", hosts: [] });
  const preview = () => Promise.resolve(plan());
  const defined: Record<string, unknown> = {
    previewRule: preview, previewAlias: preview, previewPortForward: preview, previewOneToOne: preview, previewOutboundNat: preview,
    previewPolicyHierarchyRule: preview, previewIpsecTunnel: preview, previewOpenVpnInstance: preview, previewWireguardTunnel: preview,
    ruleManagementCheck: ok, aliasManagementCheck: ok, portForwardManagementCheck: ok, oneToOneManagementCheck: ok, hierarchyRuleManagementCheck: ok,
    ipsecManagementCheck: ok, openVpnManagementCheck: ok, wireguardManagementCheck: ok,
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    getOutboundMode: () => Promise.resolve({ host_name: "fw-a", mode: "automatic", can_deploy: true }),
    getNetworkTemplate: () => Promise.resolve({}),
    previewNetworkChange: () => Promise.resolve({ token: "n".repeat(64), can_execute: true, requires_acknowledgement: false, blocks: [], risks: [], warnings: [], changes: [{ field: "descr", before: "a", after: "b" }] }),
    previewRuleManagementMany: ok,
    approvalSummary: () => Promise.resolve({ ...mocks.summary }),
    listApprovals: () => Promise.resolve([]),
    requestApproval: (...a: unknown[]) => mocks.requestApproval(...a),
  };
  // Every rollout call (deploy, remove, bulk, network execute) is refused with the approval duty; everything else a dialog asks fails quietly.
  const api = new Proxy(defined, {
    get: (target, key: string) => {
      if (target[key]) return target[key];
      if (/^(deploy|remove|bulkDeploy|executeNetwork)/.test(key)) {
        return (...args: unknown[]) => {
          mocks.refused.push({ name: key, args });
          const error = new actual.ApiError(409, "approval", "APPROVAL_REQUIRED", { hosts: "fw-a", host_ids: ["h1"], route_key: "x", can_request: true } as never);
          error.call = { method: "POST", path: `/api/${key}`, query: {}, body: { preview_token: "t".repeat(64) } };
          return Promise.reject(error);
        };
      }
      return () => Promise.reject(new Error("not mocked: " + key));
    },
  });
  return { ...actual, api };
});
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: (...a: unknown[]) => mocks.toast(...a) }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));

import { ApprovalProvider } from "@/components/ApprovalRequestDialog";
import { AliasReview } from "@/components/AliasReview";
import { BulkDeployModal } from "@/components/BulkDeployModal";
import { IpsecTunnelReview } from "@/components/IpsecTunnelReview";
import { NetworkChangeModal } from "@/components/NetworkChangeModal";
import { OneToOneReview } from "@/components/OneToOneReview";
import { OpenVpnInstanceReview } from "@/components/OpenVpnInstanceReview";
import { OutboundNatReview } from "@/components/OutboundNatReview";
import { PolicyHierarchyRuleReview } from "@/components/PolicyHierarchyRuleReview";
import { PortForwardReview } from "@/components/PortForwardReview";
import { RuleReview } from "@/components/RuleReview";
import { WireguardTunnelReview } from "@/components/WireguardTunnelReview";
import { resetApprovalStore } from "@/lib/approval";

const common = { mode: "preview" as const, onClose: () => {}, onDeployed: vi.fn(), onChanged: () => {}, onRestore: () => {} };
const obj = { id: "o1", name: "OBJ", description: "OBJ", deployments: [], effective_host_ids: ["h1"], server_name: "a", peer_name: "b" } as never;

beforeEach(() => {
  resetApprovalStore();
  mocks.refused.length = 0;
  mocks.toast.mockReset();
  mocks.summary = { enabled: true, mode: "all", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 };
  mocks.requestApproval.mockReset().mockResolvedValue({ id: "req-1", status: "open", expires_at: "2026-12-08T10:00:00Z" });
  common.onDeployed.mockReset();
});

// What happens after the button was pressed: one refusal, one dialog, one request with that call, and no second rollout call.
async function expectRequestDialogOnce() {
  await screen.findByRole("dialog", { name: "approvals.request.title" });
  expect(screen.getAllByRole("dialog", { name: "approvals.request.title" })).toHaveLength(1);
  expect(mocks.refused).toHaveLength(1);
  fireEvent.change(screen.getByRole("textbox", { name: /approvals\.request\.commentLabel/ }), { target: { value: "please" } });
  fireEvent.click(screen.getByRole("button", { name: "approvals.request.submit" }));
  await screen.findByText("approvals.request.doneTitle");
  expect(mocks.requestApproval).toHaveBeenCalledTimes(1);
  expect(mocks.requestApproval.mock.calls[0][0]).toMatchObject({ method: "POST", path: `/api/${mocks.refused[0].name}` });
  expect(mocks.requestApproval.mock.calls[0][1]).toBe("please");
  expect(mocks.refused).toHaveLength(1);   // the approver rolls it out, not this screen: the call is not made a second time
  // The screen carries on only when the dialog is closed (that is when the button's call returns): close it, let that finish.
  fireEvent.click(screen.getAllByRole("button", { name: "common.close" }).at(-1)!);
  await waitFor(() => expect(screen.queryByRole("dialog", { name: "approvals.request.title" })).toBeNull());
  await new Promise((r) => setTimeout(r, 30));
  expect(mocks.refused).toHaveLength(1);
  // Nothing was rolled out, so the screen says nothing of the kind: no success toast, and no "failed" text left behind by a half-handled answer.
  expect(mocks.toast).not.toHaveBeenCalled();
  expect(screen.queryByText("common.requestFailed")).toBeNull();
  expect(screen.queryByText("review.pushFailed")).toBeNull();
}

describe("a refused rollout opens the request dialog and is not repeated", () => {
  const reviews: [string, () => React.ReactElement, string, boolean][] = [
    ["RuleReview", () => <RuleReview rule={obj} {...common} />, "removePreviousTarget", false],
    ["AliasReview", () => <AliasReview alias={obj} {...common} />, "removeAliasPreviousTarget", false],
    ["PortForwardReview", () => <PortForwardReview rule={obj} {...common} />, "removePortForwardPreviousTarget", false],
    ["OneToOneReview", () => <OneToOneReview rule={obj} {...common} />, "removeOneToOnePreviousTarget", false],
    ["OutboundNatReview", () => <OutboundNatReview rule={obj} {...common} />, "removeOutboundNatPreviousTarget", false],
    ["PolicyHierarchyRuleReview", () => <PolicyHierarchyRuleReview rule={obj} {...common} />, "removePolicyHierarchyPreviousTarget", false],
    ["IpsecTunnelReview", () => <IpsecTunnelReview tunnel={obj} {...common} />, "removeIpsecTunnelPreviousTarget", true],
    ["OpenVpnInstanceReview", () => <OpenVpnInstanceReview instance={obj} {...common} />, "removeOpenVpnInstancePreviousTarget", true],
    ["WireguardTunnelReview", () => <WireguardTunnelReview tunnel={obj} {...common} />, "removeWireguardTunnelPreviousTarget", true],
  ];

  for (const [name, element, removeCall, twoStep] of reviews) {
    it(`${name}: the deploy button says "request approval", a double click files one dialog, nothing is rolled out or repeated`, async () => {
      render(<ApprovalProvider>{element()}</ApprovalProvider>);
      if (twoStep) fireEvent.click(await screen.findByRole("button", { name: "review.armWarning" }));
      const button = await screen.findByRole("button", { name: "approvals.requestButton" });
      expect(screen.queryByRole("button", { name: /review\.deployNow|review\.yesDeploy/ })).toBeNull();
      fireEvent.click(button);
      fireEvent.click(button);
      fireEvent.click(button);
      await expectRequestDialogOnce();
      expect(common.onDeployed).not.toHaveBeenCalled();
      // A VPN push is armed by a second click; once asked for, the arming is gone (a new try starts from the warning again).
      if (twoStep) expect(await screen.findByRole("button", { name: "review.armWarning" })).toBeInTheDocument();
    });

    it(`${name}: taking a firewall off (${removeCall}) asks for an approval too`, async () => {
      render(<ApprovalProvider>{element()}</ApprovalProvider>);
      // One click: the question that comes first is a modal of its own in the app, so there is no second click to be had.
      fireEvent.click(await screen.findByRole("button", { name: "review.removeFromHost" }));
      await expectRequestDialogOnce();
      expect(mocks.refused[0].name).toBe(removeCall);
    });
  }

  it("RV3-V4: behind the request dialog the button is no longer 'Requesting...' (the refusal has arrived, the call is over)", async () => {
    render(<ApprovalProvider><AliasReview alias={obj} {...common} /></ApprovalProvider>);
    fireEvent.click(await screen.findByRole("button", { name: "approvals.requestButton" }));
    await screen.findByRole("dialog", { name: "approvals.request.title" });
    expect(screen.queryByText("approvals.requesting")).toBeNull();
    // Even with the dialog still open (nothing filed yet) the button behind it is back to its label.
    expect(screen.getAllByText("approvals.requestButton").length).toBeGreaterThan(0);
  });

  it("BulkDeployModal: one request for the whole selection, not one per rule", async () => {
    render(<ApprovalProvider><BulkDeployModal rules={[{ id: "r1", description: "R1", deployments: [] }, { id: "r2", description: "R2", deployments: [] }] as never} onClose={() => {}} onDone={() => {}} /></ApprovalProvider>);
    const button = await screen.findByRole("button", { name: "approvals.requestButton" });
    fireEvent.click(button);
    fireEvent.click(button);
    await expectRequestDialogOnce();
    expect(mocks.refused[0].name).toBe("bulkDeployRules");
    expect(screen.queryByText("rules.bulk.summary")).toBeNull();   // no result list: nothing was rolled out
  });

  it("NetworkChangeModal: the change is requested, the dialog does not close with Escape while the request dialog is open", async () => {
    const onClose = vi.fn();
    render(<ApprovalProvider><NetworkChangeModal hostId="h1" hostName="fw-a" kind="vlan" action="del" uuid="u1" onClose={onClose} onDone={() => {}} /></ApprovalProvider>);
    const button = await screen.findByRole("button", { name: "approvals.requestButton" });
    fireEvent.click(button);
    fireEvent.click(button);
    await screen.findByRole("dialog", { name: "approvals.request.title" });
    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "approvals.request.title" })).toBeNull());
    expect(onClose).not.toHaveBeenCalled();   // Escape closed the request dialog only
    expect(mocks.refused).toHaveLength(1);
  });
});

describe("the label follows the kind of change (Q-1)", () => {
  it("a rollout of an area that is taken out of the duty keeps the old label, one that is under it asks for an approval", async () => {
    mocks.summary = { ...mocks.summary, areas: ["vpn", "network"] } as typeof mocks.summary;
    const first = render(<ApprovalProvider><AliasReview alias={obj} {...common} /></ApprovalProvider>);
    expect(await screen.findByRole("button", { name: "review.deployNow" })).toBeInTheDocument();     // "policy" is out
    first.unmount();
    resetApprovalStore();
    mocks.summary = { ...mocks.summary, areas: ["policy"] } as typeof mocks.summary;
    render(<ApprovalProvider><AliasReview alias={obj} {...common} /></ApprovalProvider>);
    expect(await screen.findByRole("button", { name: "approvals.requestButton" })).toBeInTheDocument();
  });

  it("a network change follows the kind in the dialog: a VLAN is 'network', a tunable is 'system'", async () => {
    mocks.summary = { ...mocks.summary, areas: ["system"] } as typeof mocks.summary;       // "network" is out
    const vlan = render(<ApprovalProvider><NetworkChangeModal hostId="h1" hostName="fw-a" kind="vlan" action="del" uuid="u1" onClose={() => {}} onDone={() => {}} /></ApprovalProvider>);
    expect(await screen.findByRole("button", { name: "network.change.apply" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "approvals.requestButton" })).toBeNull();
    vlan.unmount();
    resetApprovalStore();
    render(<ApprovalProvider><NetworkChangeModal hostId="h1" hostName="fw-a" kind="tunable" action="del" uuid="u1" onClose={() => {}} onDone={() => {}} /></ApprovalProvider>);
    expect(await screen.findByRole("button", { name: "approvals.requestButton" })).toBeInTheDocument();
  });

  it("a server that does not send the areas keeps every label as it was", async () => {
    render(<ApprovalProvider><AliasReview alias={obj} {...common} /></ApprovalProvider>);
    expect(await screen.findByRole("button", { name: "approvals.requestButton" })).toBeInTheDocument();
  });
});

describe("with the duty off nothing changes", () => {
  it("the button keeps its words and there is no request dialog", async () => {
    mocks.summary = { ...mocks.summary, enabled: false, mode: "off" };
    render(<ApprovalProvider><AliasReview alias={obj} {...common} /></ApprovalProvider>);
    expect(await screen.findByRole("button", { name: "review.deployNow" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "approvals.requestButton" })).toBeNull();
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByRole("dialog", { name: "approvals.request.title" })).toBeNull();
  });

  it("mode selected: only a firewall on the list gets the new label", async () => {
    mocks.summary = { ...mocks.summary, mode: "selected", host_ids: ["h9"] };
    const first = render(<ApprovalProvider><AliasReview alias={obj} {...common} /></ApprovalProvider>);
    expect(await screen.findByRole("button", { name: "review.deployNow" })).toBeInTheDocument();
    first.unmount();
    resetApprovalStore();
    mocks.summary = { ...mocks.summary, mode: "selected", host_ids: ["h2"] };
    render(<ApprovalProvider><AliasReview alias={obj} {...common} /></ApprovalProvider>);
    expect(await screen.findByRole("button", { name: "approvals.requestButton" })).toBeInTheDocument();
  });

  it("an account that rolls out directly (exempt) keeps the old label, and a refusal still reaches the dialog if the server insists", async () => {
    mocks.summary = { ...mocks.summary, exempt: true };
    render(<ApprovalProvider><AliasReview alias={obj} {...common} /></ApprovalProvider>);
    const button = await screen.findByRole("button", { name: "review.deployNow" });
    fireEvent.click(button);
    await screen.findByRole("dialog", { name: "approvals.request.title" });   // the 409 is the net
  });
});
