import { act, configure, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// R18 F1, "off": with the approval duty switched off (the default) every dialog that rolls something out looks exactly like it did
// before the duty existed. The snapshots in __snapshots__ were taken from the tree BEFORE the approval code went in and must not change.
configure({ asyncUtilTimeout: 5000 });

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const host = (id: string, name: string, extra: Record<string, unknown> = {}) => ({ host_id: id, host_name: name, action: "update", changes: [{ field: "descr", before: "old", after: "new" }], message: null, can_remove: false, can_retry_rollback: false, ...extra });
  const plan = () => ({ token: "t".repeat(64), basis: "basis", warnings: [], can_deploy: true, hosts: [host("h1", "fw-a"), host("h2", "fw-b", { action: "retained", can_remove: true, can_retry_rollback: true })] });
  const ok = () => Promise.resolve({ risk: "none", hosts: [] });
  const preview = () => Promise.resolve(plan());
  const defined: Record<string, unknown> = {
    previewRule: preview, previewAlias: preview, previewPortForward: preview, previewOneToOne: preview, previewOutboundNat: preview,
    previewPolicyHierarchyRule: preview, previewIpsecTunnel: preview, previewOpenVpnInstance: preview, previewWireguardTunnel: preview,
    ruleManagementCheck: ok, aliasManagementCheck: ok, portForwardManagementCheck: ok, oneToOneManagementCheck: ok, hierarchyRuleManagementCheck: ok,
    ipsecManagementCheck: ok, openVpnManagementCheck: ok, wireguardManagementCheck: ok,
    // The live comparison next to a preview (1.48) with nothing to report: it renders nothing.
    ruleLiveState: () => Promise.resolve([]), aliasLiveState: () => Promise.resolve([]), policyHierarchyRuleLiveState: () => Promise.resolve([]),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    getNetworkTemplate: () => Promise.resolve({}),
    previewNetworkChange: () => Promise.resolve({ token: "n".repeat(64), can_execute: true, requires_acknowledgement: false, blocks: [], risks: [], warnings: [], changes: [{ field: "descr", before: "a", after: "b" }] }),
    // The summary of the approval duty: off.
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    me: () => Promise.resolve({ authenticated: true, permissions: ["approvals.read", "approvals.request", "policy.deploy", "vpn.deploy"] }),   // (a role without the roll-out right gets locked buttons, U3b B1: the markup below is that of an account that may roll out)
    getOutboundMode: () => Promise.resolve({ host_name: "fw-a", mode: "automatic", can_deploy: true }),
  };
  // What a dialog asks beyond that (overlap hints and the like) fails like an unreachable server; none of it changes the picture.
  const api = new Proxy(defined, { get: (target, key: string) => target[key] ?? (() => Promise.reject(new Error("not mocked: " + key))) });
  return { ...actual, api };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));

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

const common = { mode: "preview" as const, onClose: () => {}, onDeployed: () => {}, onChanged: () => {}, onRestore: () => {} };
const obj = { id: "o1", name: "OBJ", description: "OBJ", deployments: [], effective_host_ids: ["h1"] } as never;

// React's generated ids (useId) depend on how many components were rendered before; they say nothing about what the dialog looks like.
async function snapshotOf(): Promise<string> {
  await act(async () => { await new Promise((r) => setTimeout(r, 80)); });
  return document.body.innerHTML.replace(/ (id|for|aria-labelledby|aria-describedby)="[^"]*"/g, "");
}

beforeEach(() => document.body.replaceChildren());

describe("approvals off: the dialogs that roll something out are unchanged", () => {
  const reviews: [string, () => React.ReactElement][] = [
    ["RuleReview", () => <RuleReview rule={obj} {...common} />],
    ["AliasReview", () => <AliasReview alias={obj} {...common} />],
    ["PortForwardReview", () => <PortForwardReview rule={obj} {...common} />],
    ["OneToOneReview", () => <OneToOneReview rule={obj} {...common} />],
    ["OutboundNatReview", () => <OutboundNatReview rule={obj} {...common} />],
    ["PolicyHierarchyRuleReview", () => <PolicyHierarchyRuleReview rule={obj} {...common} />],
    ["IpsecTunnelReview", () => <IpsecTunnelReview tunnel={obj} {...common} />],
    ["OpenVpnInstanceReview", () => <OpenVpnInstanceReview instance={obj} {...common} />],
    ["WireguardTunnelReview", () => <WireguardTunnelReview tunnel={obj} {...common} />],
  ];
  for (const [name, element] of reviews) {
    it(`${name} (deploy and remove buttons)`, async () => {
      render(element());
      await screen.findByRole("button", { name: /review\.deployNow|review\.armWarning/ });
      expect(await snapshotOf()).toMatchSnapshot();
    });
  }

  it("BulkDeployModal", async () => {
    render(<BulkDeployModal rules={[{ id: "r1", description: "R1", deployments: [] }, { id: "r2", description: "R2", deployments: [] }] as never} onClose={() => {}} onDone={() => {}} />);
    await screen.findByRole("button", { name: /rules\.bulk\.deploy/ });
    expect(await snapshotOf()).toMatchSnapshot();
  });

  it("NetworkChangeModal (delete: the review step)", async () => {
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="vlan" action="del" uuid="u1" onClose={() => {}} onDone={() => {}} />);
    await screen.findByRole("button", { name: "network.change.apply" });
    expect(await snapshotOf()).toMatchSnapshot();
  });
});
