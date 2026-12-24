import { configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { failedHosts } from "@/lib/deployOutcome";

configure({ asyncUtilTimeout: 5000 });
vi.setConfig({ testTimeout: 20000 });

// RV15b M10: the toast after a roll-out is green only when no firewall failed; a failed push (502 after the commit) reloads the parent in the VPN, rule and alias dialogs.
const mocks = vi.hoisted(() => ({ toast: vi.fn(), deploy: vi.fn() }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: (...a: unknown[]) => mocks.toast(...a) }) }));
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", setLanguage: () => {}, errorMessage: (_e: unknown, key?: string) => key ?? "err",
}));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
const plan = { token: "t".repeat(64), basis: "", warnings: [], can_deploy: true, hosts: [{ host_id: "h1", host_name: "fw-a", action: "update", changes: [], message: null, can_remove: false, can_retry_rollback: false }] };
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const none = () => Promise.resolve({ risk: "none", hosts: [{ host_id: "id-fw-a", host_name: "fw-a", status: "ok", risk: "none", opnexus_address_known: true, findings: [] }] });
  const api = new Proxy({
    ruleManagementCheck: none, aliasManagementCheck: none, portForwardManagementCheck: none, oneToOneManagementCheck: none, hierarchyRuleManagementCheck: none,
    ipsecManagementCheck: none, openVpnManagementCheck: none, wireguardManagementCheck: none, outboundNatManagementCheck: none, nptManagementCheck: none,
    me: () => Promise.reject(new Error("unknown")),        // rights unknown = nothing is locked, like the dialogs' other tests
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    aliasCapacityCheck: () => Promise.resolve({ risk: "none", hosts: [] }),
    ruleOverlap: () => Promise.resolve({ hosts: [] }),
    auditOperations: () => Promise.resolve({ items: [] }),
    previewRule: () => Promise.resolve(plan), previewAlias: () => Promise.resolve(plan), previewIpsecTunnel: () => Promise.resolve(plan), previewWireguardTunnel: () => Promise.resolve(plan),
    previewOpenVpnInstance: () => Promise.resolve(plan), previewPolicyHierarchyRule: () => Promise.resolve(plan), previewPortForward: () => Promise.resolve(plan),
    deployRule: (...a: unknown[]) => mocks.deploy("rule", ...a), deployAlias: (...a: unknown[]) => mocks.deploy("alias", ...a),
    deployIpsecTunnel: (...a: unknown[]) => mocks.deploy("ipsec", ...a), deployWireguardTunnel: (...a: unknown[]) => mocks.deploy("wireguard", ...a),
    deployOpenVpnInstance: (...a: unknown[]) => mocks.deploy("openvpn", ...a), deployPolicyHierarchyRule: (...a: unknown[]) => mocks.deploy("hierarchy", ...a),
    deployPortForward: (...a: unknown[]) => mocks.deploy("port-forward", ...a),
  } as Record<string, unknown>, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) });
  return { ...actual, api };
});

import { RuleReview } from "@/components/RuleReview";
import { AliasReview } from "@/components/AliasReview";
import { PortForwardReview } from "@/components/PortForwardReview";
import { IpsecTunnelReview } from "@/components/IpsecTunnelReview";
import { WireguardTunnelReview } from "@/components/WireguardTunnelReview";
import { OpenVpnInstanceReview } from "@/components/OpenVpnInstanceReview";
import { PolicyHierarchyRuleReview } from "@/components/PolicyHierarchyRuleReview";

const dep = (host_name: string, status: string) => ({ host_id: host_name, host_name, status, message: null, revert_deadline: null });
let onDeployed: ReturnType<typeof vi.fn>;
let onChanged: ReturnType<typeof vi.fn>;
const common = () => ({ mode: "preview" as const, onClose: () => {}, onDeployed, onChanged, onRestore: () => {} });
type Case = { name: string; vpn: boolean; render: () => ReturnType<typeof render> };
const cases: Case[] = [
  { name: "rule", vpn: false, render: () => render(<RuleReview rule={{ id: "r1", description: "r", deployments: [] } as never} {...common()} />) },
  { name: "alias", vpn: false, render: () => render(<AliasReview alias={{ id: "a1", name: "A", deployments: [] } as never} {...common()} />) },
  { name: "port-forward", vpn: false, render: () => render(<PortForwardReview rule={{ id: "p1", description: "p", deployments: [] } as never} {...common()} />) },
  { name: "hierarchy", vpn: false, render: () => render(<PolicyHierarchyRuleReview rule={{ id: "h1", description: "h", deployments: [] } as never} {...common()} />) },
  { name: "ipsec", vpn: true, render: () => render(<IpsecTunnelReview tunnel={{ id: "i1", description: "s", deployments: [] } as never} {...common()} />) },
  { name: "openvpn", vpn: true, render: () => render(<OpenVpnInstanceReview instance={{ id: "o1", description: "o", deployments: [] } as never} {...common()} />) },
  { name: "wireguard", vpn: true, render: () => render(<WireguardTunnelReview tunnel={{ id: "w1", server_name: "a", peer_name: "b", deployments: [] } as never} {...common()} />) },
];

beforeEach(() => { mocks.toast.mockReset(); mocks.deploy.mockReset(); onDeployed = vi.fn(); onChanged = vi.fn(); });

async function deployNow(vpn: boolean) {
  const first = await screen.findByRole("button", { name: vpn ? "review.armWarning" : "review.deployNow" });
  await waitFor(() => expect(first).toBeEnabled());
  fireEvent.click(first);
  if (vpn) fireEvent.click(await screen.findByRole("button", { name: "review.yesDeploy" }));
}

describe("failedHosts", () => {
  it("names the firewalls with error or revert_failed, and only those", () => {
    expect(failedHosts({ deployments: [dep("fw-a", "pending"), dep("fw-b", "error"), dep("fw-c", "revert_failed"), dep("fw-d", "success")] as never })).toEqual(["fw-b", "fw-c"]);
    expect(failedHosts(null)).toEqual([]);
    expect(failedHosts({})).toEqual([]);
  });
});

describe.each(cases)("$name roll-out dialog (RV15b M10)", (c) => {
  it("shows a green toast when it went through everywhere", async () => {
    mocks.deploy.mockResolvedValue({ deployments: [dep("fw-a", "pending"), dep("fw-b", "success")] });
    c.render();
    await deployNow(c.vpn);
    await waitFor(() => expect(onDeployed).toHaveBeenCalled());
    expect(mocks.toast.mock.calls[0][1]).toBe("success");
  });

  it("names the failed firewall in a red toast instead of the green 'rolled out'", async () => {
    mocks.deploy.mockResolvedValue({ deployments: [dep("fw-a", "pending"), dep("fw-b", "error")] });
    c.render();
    await deployNow(c.vpn);
    await waitFor(() => expect(mocks.toast).toHaveBeenCalled());
    expect(mocks.toast).toHaveBeenCalledWith(expect.stringContaining("fw-b"), "danger");
    expect(mocks.toast.mock.calls.some((x) => x[1] === "success")).toBe(false);
  });

  it("reloads the list when the request itself failed (the change may have been written)", async () => {
    mocks.deploy.mockRejectedValue(new Error("502"));
    c.render();
    await deployNow(c.vpn);
    await waitFor(() => expect(onChanged).toHaveBeenCalled());
    expect(onDeployed).not.toHaveBeenCalled();
  });
});
