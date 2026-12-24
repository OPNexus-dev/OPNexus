import { configure, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// U3b B1: an account that may prepare but not roll out (a custom role without policy.deploy / vpn.deploy) must not see a live "Roll out now" or
// "Remove from firewall": the controls are disabled WITH a lock (the same pattern as the accounts pages). The server still refuses.
configure({ asyncUtilTimeout: 5000 });

let held: string[];

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const host = (id: string, name: string, extra: Record<string, unknown> = {}) => ({ host_id: id, host_name: name, action: "update", changes: [{ field: "descr", before: "old", after: "new" }], message: null, can_remove: false, can_retry_rollback: false, ...extra });
  const plan = () => ({ token: "t".repeat(64), basis: "basis", warnings: [], can_deploy: true, hosts: [host("h1", "fw-a"), host("h2", "fw-b", { action: "retained", can_remove: true, can_retry_rollback: true })] });
  const ok = () => Promise.resolve({ risk: "none", hosts: [] });
  const preview = () => Promise.resolve(plan());
  const defined: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "u3b-viewer", role_name: "U3b Viewer", permissions: held, read_only: false }),
    previewRule: preview, previewAlias: preview, previewPortForward: preview, previewOneToOne: preview, previewOutboundNat: preview,
    previewPolicyHierarchyRule: preview, previewIpsecTunnel: preview, previewOpenVpnInstance: preview, previewWireguardTunnel: preview,
    ruleManagementCheck: ok, aliasManagementCheck: ok, portForwardManagementCheck: ok, oneToOneManagementCheck: ok, hierarchyRuleManagementCheck: ok,
    ipsecManagementCheck: ok, openVpnManagementCheck: ok, wireguardManagementCheck: ok, aliasCapacityCheck: () => Promise.resolve({ risk: "none", hosts: [] }),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    listCategories: () => Promise.resolve([]),
    getOutboundMode: () => Promise.resolve({ host_name: "fw-a", mode: "automatic", can_deploy: true }),
  };
  return { ...actual, api: new Proxy(defined, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));

import { ApprovalProvider } from "@/components/ApprovalRequestDialog";
import { AliasReview } from "@/components/AliasReview";
import { IpsecTunnelReview } from "@/components/IpsecTunnelReview";
import { OneToOneReview } from "@/components/OneToOneReview";
import { OpenVpnInstanceReview } from "@/components/OpenVpnInstanceReview";
import { OutboundNatReview } from "@/components/OutboundNatReview";
import { PolicyHierarchyRuleReview } from "@/components/PolicyHierarchyRuleReview";
import { PortForwardReview } from "@/components/PortForwardReview";
import { RuleReview } from "@/components/RuleReview";
import { WireguardTunnelReview } from "@/components/WireguardTunnelReview";
import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";

const common = { mode: "preview" as const, onClose: () => {}, onDeployed: () => {}, onChanged: () => {}, onRestore: () => {} };
const obj = { id: "o1", name: "OBJ", description: "OBJ", deployments: [], effective_host_ids: ["h1"], server_name: "a", peer_name: "b" } as never;

beforeEach(() => {
  forgetPermissions(); resetApprovalStore();
  held = ["hosts.read", "policy.read", "policy.write", "vpn.read", "vpn.write"];      // prepares, but may not roll out
});

const reviews: [string, () => React.ReactElement, boolean][] = [
  ["RuleReview", () => <RuleReview rule={obj} {...common} />, false],
  ["AliasReview", () => <AliasReview alias={obj} {...common} />, false],
  ["PortForwardReview", () => <PortForwardReview rule={obj} {...common} />, false],
  ["OneToOneReview", () => <OneToOneReview rule={obj} {...common} />, false],
  ["OutboundNatReview", () => <OutboundNatReview rule={obj} {...common} />, false],
  ["PolicyHierarchyRuleReview", () => <PolicyHierarchyRuleReview rule={obj} {...common} />, false],
  ["IpsecTunnelReview", () => <IpsecTunnelReview tunnel={obj} {...common} />, true],
  ["OpenVpnInstanceReview", () => <OpenVpnInstanceReview instance={obj} {...common} />, true],
  ["WireguardTunnelReview", () => <WireguardTunnelReview tunnel={obj} {...common} />, true],
];

describe("U3b B1: no live roll-out buttons without the roll-out right", () => {
  for (const [name, element, vpn] of reviews) {
    it(`${name}: the deploy and remove buttons are disabled and sit inside a lock`, async () => {
      render(<ApprovalProvider>{element()}</ApprovalProvider>);
      // The lock wraps the button once the account's rights have arrived: ask the DOM again each time (the button is a new element then).
      await waitFor(() => expect(screen.getByRole("button", { name: "review.removeFromHost" }).closest('[role="group"]')).not.toBeNull());
      expect(screen.getByRole("button", { name: "review.removeFromHost" })).toBeDisabled();
      const push = screen.getByRole("button", { name: vpn ? "review.armWarning" : "review.deployNow" });
      expect(push).toBeDisabled();
      const lock = push.closest('[role="group"]') as HTMLElement;
      expect(lock).not.toBeNull();
      expect(lock.getAttribute("aria-label")).toBe("permissionLock.label");   // (the test language returns the key of the sentence)
      expect(within(lock).getByRole("button")).toBe(push);
    });

    it(`${name}: an account with the roll-out right gets enabled buttons and no lock`, async () => {
      held = [...held, "policy.deploy", "vpn.deploy"];
      render(<ApprovalProvider>{element()}</ApprovalProvider>);
      const push = await screen.findByRole("button", { name: vpn ? "review.armWarning" : "review.deployNow" });
      await new Promise((r) => setTimeout(r, 50));                       // let the answer about the rights arrive: it must not lock anything
      expect(push).toBeEnabled();
      expect(push.closest('[role="group"]')).toBeNull();
      expect(screen.getByRole("button", { name: "review.removeFromHost" })).toBeEnabled();
    });
  }
});
