import { configure, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

configure({ asyncUtilTimeout: 1500 });

let previewAnswer: Record<string, unknown>;
const hosts = (changes: unknown[]) => [{ host_id: "h1", host_name: "fw-a", action: "update", status: null, message: null, can_remove: false, can_retry_rollback: false, changes }];

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: ["policy.read", "policy.write", "policy.deploy", "vpn.read", "vpn.deploy"], read_only: false }),
    previewRule: () => Promise.resolve(previewAnswer),
    previewOpenVpnInstance: () => Promise.resolve(previewAnswer),
    getHostCertificates: () => Promise.resolve([{ uuid: "u1", refid: "6ac8aa54744e9", descr: "Web GUI TLS certificate", common_name: null }]),
    getHostCas: () => Promise.resolve([{ uuid: "u2", refid: "6ac90b77c02c2", descr: "FW3-CA", common_name: null }]),
    listCategories: () => Promise.resolve([]),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    ruleManagementCheck: () => Promise.resolve({ risk: "none", hosts: [] }),
    openVpnManagementCheck: () => Promise.resolve({ risk: "none", hosts: [] }),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});
vi.mock("@/components/LanguageProvider", async () => {
  const { translate } = await import("@/lib/i18n");
  const lang = "en" as const;
  const useLanguage = () => ({
    language: "en", locale: "en-GB", setLanguage: () => {},
    t: (key: string, params?: Record<string, string | number>) => translate(lang, key, params),
    tn: (key: string) => key, ts: (s: string) => s, errorMessage: () => "err",
  });
  return { useLanguage };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));

import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";
import { RuleReview } from "@/components/RuleReview";
import { OpenVpnInstanceReview } from "@/components/OpenVpnInstanceReview";
import type { OpenVpnInstance, Rule } from "@/lib/api";

beforeEach(() => { forgetPermissions(); resetApprovalStore(); });

const rule = (extra: Record<string, unknown>) => ({ id: "r1", description: "Web", source_net: "any", destination_net: "any", source_port: "", destination_port: "", deployments: [], ...extra }) as unknown as Rule;
const plan = (changes: unknown[] = []) => ({ token: "t".repeat(64), can_deploy: true, basis: "", warnings: [], category_blocks: [], hosts: hosts(changes) });

describe("RV21b U4: a rule field that looks like an invalid alias name", () => {
  it("warns (amber, not blocking) before the roll-out, naming the field and the entry", async () => {
    previewAnswer = plan();
    render(<RuleReview rule={rule({ source_net: "1web" })} mode="preview" onClose={() => {}} onDeployed={() => {}} onChanged={() => {}} onRestore={() => {}} />);
    const note = await screen.findByTestId("bad-alias-name");
    expect(note).toHaveTextContent("1web");
    expect(note).toHaveTextContent("Source");
    expect(note.className).toContain("flame");
  });
  it("says nothing for addresses, networks, alias names and port ranges", async () => {
    previewAnswer = plan();
    render(<RuleReview rule={rule({ source_net: "203.0.113.7, 198.51.100.0/24, web1", destination_net: "any", destination_port: "80, 8000-8100, https_ports" })} mode="preview" onClose={() => {}} onDeployed={() => {}} onChanged={() => {}} onRestore={() => {}} />);
    await screen.findByText("Reload");
    expect(screen.queryByTestId("bad-alias-name")).toBeNull();
  });
  it("a port field with an entry that starts with a digit but is no port is named too", async () => {
    previewAnswer = plan();
    render(<RuleReview rule={rule({ destination_port: "9x, 443" })} mode="preview" onClose={() => {}} onDeployed={() => {}} onChanged={() => {}} onRestore={() => {}} />);
    expect(await screen.findByTestId("bad-alias-name")).toHaveTextContent("9x");
  });
});

describe("RV21b F-8: the OpenVPN review", () => {
  it("shows the names of the certificate and the CA, and words for role, protocol and key mode", async () => {
    previewAnswer = { token: "t".repeat(64), can_deploy: true, basis: "", warnings: [], hosts: hosts([
      { field: "instance.ca", before: null, after: "6ac90b77c02c2" }, { field: "instance.cert", before: null, after: "6ac8aa54744e9" },
      { field: "instance.role", before: null, after: "server" }, { field: "instance.proto", before: null, after: "udp" }, { field: "statickey.mode", before: null, after: "crypt" },
    ]) };
    render(<OpenVpnInstanceReview instance={{ id: "o1", description: "ovpn", deployments: [] } as unknown as OpenVpnInstance} mode="preview" onClose={() => {}} onDeployed={() => {}} onChanged={() => {}} onRestore={() => {}} />);
    expect(await screen.findByText("FW3-CA")).toBeInTheDocument();
    expect(await screen.findByText("Web GUI TLS certificate")).toBeInTheDocument();
    expect(screen.queryByText("6ac90b77c02c2")).toBeNull();
    expect(screen.getByText("Server")).toBeInTheDocument();
    expect(screen.getByText("UDP")).toBeInTheDocument();
    expect(screen.getByText(/^crypt \(encrypted/)).toBeInTheDocument();
  });
});
