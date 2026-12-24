import { configure, render, screen, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

configure({ asyncUtilTimeout: 1500 });

// RV17c B1/B2: the review tables of outbound NAT and the three VPN kinds name their fields like the forms do, in both languages; an unknown key stays as it is; a secret stays masked.
const lang = vi.hoisted(() => ({ code: "en" as "en" | "de" }));
let previewAnswer: Record<string, unknown>;
const hosts = (changes: unknown[]) => [{ host_id: "h1", host_name: "fw-a", action: "update", status: null, message: null, can_remove: false, can_retry_rollback: false, changes }];

vi.mock("@/components/LanguageProvider", async () => {
  const { translate, translateCount, translateServerText } = await import("@/lib/i18n");
  return {
    useLanguage: () => ({
      language: lang.code, locale: lang.code === "de" ? "de-DE" : "en-GB", setLanguage: () => {},
      t: (key: string, params?: Record<string, string | number>) => translate(lang.code, key, params),
      tn: (key: string, n: number, params?: Record<string, string | number>) => translateCount(lang.code, key, n, params),
      ts: (text: string) => translateServerText(lang.code, text),
      errorMessage: (_e: unknown, fallback = "common.requestFailed") => translate(lang.code, fallback),
    }),
  };
});
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: ["policy.read", "policy.deploy", "vpn.read", "vpn.deploy"], read_only: false }),
    previewWireguardTunnel: () => Promise.resolve(previewAnswer),
    previewIpsecTunnel: () => Promise.resolve(previewAnswer),
    previewOpenVpnInstance: () => Promise.resolve(previewAnswer),
    previewOutboundNat: () => Promise.resolve(previewAnswer),
    getOutboundMode: () => Promise.resolve({ host_name: "fw-a", mode: "automatic", can_deploy: true }),
    wireguardManagementCheck: () => Promise.resolve({ level: "ok", findings: [] }),
    ipsecManagementCheck: () => Promise.resolve({ level: "ok", findings: [] }),
    openVpnManagementCheck: () => Promise.resolve({ level: "ok", findings: [] }),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));

import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";
import { WireguardTunnelReview } from "@/components/WireguardTunnelReview";
import { IpsecTunnelReview } from "@/components/IpsecTunnelReview";
import { OpenVpnInstanceReview } from "@/components/OpenVpnInstanceReview";
import { OutboundNatReview } from "@/components/OutboundNatReview";
import type { IpsecTunnel, OpenVpnInstance, OutboundNat, WireguardTunnel } from "@/lib/api";

beforeEach(() => { forgetPermissions(); resetApprovalStore(); document.body.replaceChildren(); lang.code = "en"; });

const noop = () => {};
const base = { token: "t".repeat(64), can_deploy: true, basis: "", warnings: [] as string[] };
const rowOf = (label: string) => screen.getByText(label).closest("tr") as HTMLElement;

describe("RV17c B1: outbound NAT review", () => {
  const nat = { id: "n1", description: "rv17c onat1", effective_host_ids: ["h1"], deployments: [] } as unknown as OutboundNat;
  const changes = [
    { field: "source_not", before: null, after: "0" }, { field: "destination_not", before: null, after: "1" },
    { field: "target", before: null, after: "198.51.100.7" }, { field: "target_port", before: null, after: "8443" },
  ];

  it("English: words for the keys, Yes/No for the switches, the port stays a number", async () => {
    previewAnswer = { ...base, hosts: hosts(changes) };
    render(<OutboundNatReview rule={nat} mode="preview" onClose={noop} onDeployed={noop} onChanged={noop} onRestore={noop} />);
    expect(await screen.findByText("Translation target")).toBeInTheDocument();
    expect(within(rowOf("Source inverted")).getByText("No")).toBeInTheDocument();
    expect(within(rowOf("Destination inverted")).getByText("Yes")).toBeInTheDocument();
    expect(rowOf("Translated port")).toHaveTextContent("8443");
    expect(screen.queryByText(/source_not|destination_not|target_port/)).toBeNull();
  });

  it("German", async () => {
    lang.code = "de";
    previewAnswer = { ...base, hosts: hosts(changes) };
    render(<OutboundNatReview rule={nat} mode="preview" onClose={noop} onDeployed={noop} onChanged={noop} onRestore={noop} />);
    expect(await screen.findByText("Übersetzungsziel")).toBeInTheDocument();
    expect(screen.getByText("Übersetzter Port")).toBeInTheDocument();
    expect(within(rowOf("Quelle invertiert")).getByText("Nein")).toBeInTheDocument();
  });
});

describe("RV17c B2: the VPN reviews", () => {
  it("WireGuard: words for the keys, the keepalive stays a number, the secrets keep their masked value, an unknown key stays as it is", async () => {
    previewAnswer = { ...base, hosts: hosts([
      { field: "server.tunneladdress", before: null, after: "10.9.0.1/24" }, { field: "server.disableroutes", before: null, after: "0" }, { field: "peer.keepalive", before: "25", after: "30" },
      { field: "Server-Privatschlüssel", before: null, after: "•••" }, { field: "peer.futurefield", before: null, after: "x" }]) };
    render(<WireguardTunnelReview tunnel={{ id: "w1", server_name: "wg0", peer_name: "p", deployments: [] } as unknown as WireguardTunnel} mode="preview" onClose={noop} onDeployed={noop} onChanged={noop} onRestore={noop} />);
    expect(await screen.findByText("Tunnel network (CIDR)")).toBeInTheDocument();
    expect(within(rowOf("Do not add routes")).getByText("No")).toBeInTheDocument();
    expect(rowOf("Keepalive in seconds")).toHaveTextContent(/25.*30/);
    expect(rowOf("Server private key")).toHaveTextContent("•••");
    expect(screen.getByText("peer.futurefield")).toBeInTheDocument();
    expect(screen.queryByText(/server\.tunneladdress|peer\.keepalive|server\.disableroutes/)).toBeNull();
  });

  it("IPsec (German)", async () => {
    lang.code = "de";
    previewAnswer = { ...base, hosts: hosts([
      { field: "connection.enabled", before: "0", after: "1" }, { field: "child.local_ts", before: null, after: "192.0.2.0/24" }, { field: "psk.keyType", before: null, after: "PSK" }, { field: "Pre-Shared-Key", before: null, after: "•••" }]) };
    render(<IpsecTunnelReview tunnel={{ id: "i1", description: "t", deployments: [] } as unknown as IpsecTunnel} mode="preview" onClose={noop} onDeployed={noop} onChanged={noop} onRestore={noop} />);
    expect(await screen.findByText("Lokales Netz (CIDR)")).toBeInTheDocument();
    expect(rowOf("Tunnel aktiv")).toHaveTextContent(/Nein.*Ja/);
    expect(screen.getByText("Pre-Shared-Key: Art")).toBeInTheDocument();
    expect(rowOf("Pre-Shared-Key")).toHaveTextContent("•••");
    expect(screen.queryByText(/child\.local_ts|psk\.keyType/)).toBeNull();
  });

  it("OpenVPN", async () => {
    previewAnswer = { ...base, hosts: hosts([
      { field: "instance.server", before: null, after: "10.8.0.0/24" }, { field: "instance.enabled", before: null, after: "1" }, { field: "Static-Key", before: null, after: "•••" }]) };
    render(<OpenVpnInstanceReview instance={{ id: "o1", description: "i", deployments: [] } as unknown as OpenVpnInstance} mode="preview" onClose={noop} onDeployed={noop} onChanged={noop} onRestore={noop} />);
    expect(await screen.findByText("Tunnel network (CIDR)")).toBeInTheDocument();
    expect(within(rowOf("Instance active")).getByText("Yes")).toBeInTheDocument();
    expect(rowOf("Static key")).toHaveTextContent("•••");
  });
});
