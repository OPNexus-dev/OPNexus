import { configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi, type Mock } from "vitest";
import type { RuleManagementCheck } from "@/lib/api";

// Several dialogs mount here; a loaded machine (the build host runs other work) must not turn a slow render into a failure.
configure({ asyncUtilTimeout: 5000 });

const host = (name: string, risk: string) => ({ host_id: `id-${name}`, host_name: name, status: "ok", risk, opnexus_address_known: true, findings: risk === "blocks" ? [{ who: "opnexus", port: 443, interface: "lan", verdict: "block", sure: true }] : [] });
const check = (risk: string, names = ["fw-a"]) => ({ risk, hosts: names.map((n) => host(n, risk)) }) as unknown as RuleManagementCheck;
const plan = (token = "t".repeat(64)) => ({ token, basis: "", warnings: [], can_deploy: true, hosts: [{ host_id: "h1", host_name: "fw-a", action: "update", changes: [], message: null, can_remove: false, can_retry_rollback: false }] });

let answer: Mock<(...args: unknown[]) => unknown>;
let deploy: Mock<(...args: unknown[]) => unknown>;
let nextPlan: Mock<(...args: unknown[]) => unknown>;
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return { ...actual, api: {
    aliasManagementCheck: (...a: unknown[]) => answer("alias", ...a),
    portForwardManagementCheck: (...a: unknown[]) => answer("port-forward", ...a),
    oneToOneManagementCheck: (...a: unknown[]) => answer("one-to-one", ...a),
    hierarchyRuleManagementCheck: (...a: unknown[]) => answer("hierarchy", ...a),
    ipsecManagementCheck: (...a: unknown[]) => answer("ipsec", ...a),
    openVpnManagementCheck: (...a: unknown[]) => answer("openvpn", ...a),
    wireguardManagementCheck: (...a: unknown[]) => answer("wireguard", ...a),
    previewAlias: () => nextPlan(), previewPortForward: () => nextPlan(), previewOneToOne: () => nextPlan(), previewPolicyHierarchyRule: () => nextPlan(),
    previewIpsecTunnel: () => nextPlan(), previewOpenVpnInstance: () => nextPlan(), previewWireguardTunnel: () => nextPlan(),
    deployAlias: (...a: unknown[]) => deploy("alias", ...a), deployPortForward: (...a: unknown[]) => deploy("port-forward", ...a),
    deployOneToOne: (...a: unknown[]) => deploy("one-to-one", ...a), deployPolicyHierarchyRule: (...a: unknown[]) => deploy("hierarchy", ...a),
    deployIpsecTunnel: (...a: unknown[]) => deploy("ipsec", ...a), deployOpenVpnInstance: (...a: unknown[]) => deploy("openvpn", ...a),
    deployWireguardTunnel: (...a: unknown[]) => deploy("wireguard", ...a),
  } };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));

import { ManagementGuardHint } from "@/components/ManagementGuardHint";
import { AliasReview } from "@/components/AliasReview";
import { PortForwardReview } from "@/components/PortForwardReview";
import { OneToOneReview } from "@/components/OneToOneReview";
import { PolicyHierarchyRuleReview } from "@/components/PolicyHierarchyRuleReview";
import { IpsecTunnelReview } from "@/components/IpsecTunnelReview";
import { OpenVpnInstanceReview } from "@/components/OpenVpnInstanceReview";
import { WireguardTunnelReview } from "@/components/WireguardTunnelReview";

beforeEach(() => {
  answer = vi.fn(() => Promise.resolve(check("none")));
  deploy = vi.fn(() => Promise.resolve({}));
  nextPlan = vi.fn(() => Promise.resolve(plan()));
});

describe("ManagementGuardHint for the other paths (R12b-1)", () => {
  it("uses the check it is given and the words of its kind", async () => {
    const own = vi.fn(() => Promise.resolve(check("blocks")));
    const onChange = vi.fn();
    render(<ManagementGuardHint kind="alias" check={own} checkKey="a:1" onChange={onChange} />);
    expect(await screen.findByText("rules.management.blocksAlias")).toBeInTheDocument();
    expect(screen.getByText("rules.management.acknowledgeAlias")).toBeInTheDocument();
    expect(own).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(onChange).toHaveBeenLastCalledWith({ risk: "blocks", acknowledged: false, required: true }));
  });

  it("asks again when the key changes, not when only the function does", async () => {
    const own = vi.fn(() => Promise.resolve(check("none")));
    const { rerender } = render(<ManagementGuardHint kind="nat" check={() => own()} checkKey="a:1" />);
    await waitFor(() => expect(own).toHaveBeenCalledTimes(1));
    rerender(<ManagementGuardHint kind="nat" check={() => own()} checkKey="a:1" />);
    rerender(<ManagementGuardHint kind="nat" check={() => own()} checkKey="a:2" />);
    await waitFor(() => expect(own).toHaveBeenCalledTimes(2));
  });

  it("shows an unclear answer as a note only, but asks for the tick when the change has no way back (strict)", async () => {
    const own = () => Promise.resolve(check("unknown"));
    const onChange = vi.fn();
    const { unmount } = render(<ManagementGuardHint kind="alias" check={own} checkKey="a" onChange={onChange} />);
    expect(await screen.findByText("rules.management.unknownAlias")).toBeInTheDocument();
    expect(screen.queryByRole("checkbox")).toBeNull();
    await waitFor(() => expect(onChange).toHaveBeenLastCalledWith({ risk: "unknown", acknowledged: false, required: false }));
    unmount();
    const strict = vi.fn();
    render(<ManagementGuardHint kind="vpn" strict check={own} checkKey="v" onChange={strict} />);
    expect(await screen.findByText("rules.management.unknownVpn")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("checkbox"));
    await waitFor(() => expect(strict).toHaveBeenLastCalledWith({ risk: "unknown", acknowledged: true, required: true }));
  });
});

type Case = { name: string; kind: string; word: string; render: () => ReturnType<typeof render> };
const noop = () => {};
const common = { mode: "preview" as const, onClose: noop, onDeployed: noop, onChanged: noop, onRestore: noop };
const cases: Case[] = [
  { name: "alias", kind: "alias", word: "Alias", render: () => render(<AliasReview alias={{ id: "a1", name: "ADMINS", deployments: [] } as never} {...common} />) },
  { name: "port-forward", kind: "port-forward", word: "Nat", render: () => render(<PortForwardReview rule={{ id: "p1", description: "web", deployments: [] } as never} {...common} />) },
  { name: "one-to-one", kind: "one-to-one", word: "Nat", render: () => render(<OneToOneReview rule={{ id: "o1", description: "map", deployments: [] } as never} {...common} />) },
  { name: "hierarchy", kind: "hierarchy", word: "", render: () => render(<PolicyHierarchyRuleReview rule={{ id: "h1", description: "pre", deployments: [] } as never} {...common} />) },
];
const vpn: Case[] = [
  { name: "ipsec", kind: "ipsec", word: "Vpn", render: () => render(<IpsecTunnelReview tunnel={{ id: "i1", description: "site", deployments: [] } as never} {...common} />) },
  { name: "openvpn", kind: "openvpn", word: "Vpn", render: () => render(<OpenVpnInstanceReview instance={{ id: "o1", description: "road", deployments: [] } as never} {...common} />) },
  { name: "wireguard", kind: "wireguard", word: "Vpn", render: () => render(<WireguardTunnelReview tunnel={{ id: "w1", server_name: "a", peer_name: "b", deployments: [] } as never} {...common} />) },
];

describe.each(cases)("$name preview dialog", (c) => {
  it("holds the deploy back until a sure finding is acknowledged, then sends the acknowledgement up front", async () => {
    answer = vi.fn(() => Promise.resolve(check("blocks")));
    c.render();
    expect(await screen.findByText(`rules.management.blocks${c.word}`)).toBeInTheDocument();
    const button = screen.getByRole("button", { name: "review.deployNow" });
    await waitFor(() => expect(button).toBeDisabled());
    fireEvent.click(screen.getByRole("checkbox"));
    await waitFor(() => expect(button).toBeEnabled());
    fireEvent.click(button);
    await waitFor(() => expect(deploy).toHaveBeenCalled());
    expect(deploy.mock.calls[0][0]).toBe(c.kind);
    expect(deploy.mock.calls[0].at(-1)).toBe(true);                                     // the acknowledgement
    expect(deploy).toHaveBeenCalledTimes(1);
  });

  it("is not held back when nothing is found, and an unclear answer is a note", async () => {
    c.render();
    await waitFor(() => expect(screen.getByRole("button", { name: "review.deployNow" })).toBeEnabled());
    expect(screen.queryByRole("checkbox")).toBeNull();
    await waitFor(() => expect(answer).toHaveBeenCalledWith(c.kind, expect.any(String)));   // under load the call can come a tick later
  });

  it("shows an unclear answer without holding the deploy back", async () => {
    answer = vi.fn(() => Promise.resolve(check("unknown")));
    c.render();
    await screen.findByText(`rules.management.unknown${c.word}`);
    expect(screen.getByRole("button", { name: "review.deployNow" })).toBeEnabled();
    expect(screen.queryByRole("checkbox")).toBeNull();
  });
});

describe.each(vpn)("$name preview dialog (no way back)", (c) => {
  it("asks for the tick for a sure finding and for an unclear answer, and the arm button waits for it", async () => {
    for (const risk of ["blocks", "unknown"]) {
      answer = vi.fn(() => Promise.resolve(check(risk)));
      const { unmount } = c.render();
      await screen.findByText(`rules.management.${risk === "blocks" ? "blocks" : "unknown"}Vpn`);
      const arm = screen.getByRole("button", { name: "review.armWarning" });
      await waitFor(() => expect(arm).toBeDisabled());
      fireEvent.click(screen.getByRole("checkbox"));
      await waitFor(() => expect(arm).toBeEnabled());
      fireEvent.click(arm);
      fireEvent.click(screen.getByRole("button", { name: "review.yesDeploy" }));
      await waitFor(() => expect(deploy).toHaveBeenCalled());
      expect(deploy.mock.calls.at(-1)?.at(-1)).toBe(true);
      deploy.mockClear();
      unmount();
    }
  });

  it("does not ask for anything when the tunnel does not carry the way in", async () => {
    c.render();
    await waitFor(() => expect(screen.getByRole("button", { name: "review.armWarning" })).toBeEnabled());
    expect(screen.queryByRole("checkbox")).toBeNull();
  });
});
