import { configure, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

configure({ asyncUtilTimeout: 1500 });

// RV30 (audit 5): the first deploy to a firewall that holds the same object by hand says "will be linked" (not "Create new"), or names the conflict and holds the deploy back.
let previewAnswer: Record<string, unknown>;
let twinsAnswer: unknown;
const hosts = [{ host_id: "h1", host_name: "fw-a", action: "create", status: null, message: null, can_remove: false, can_retry_rollback: false, changes: [] }];

const lang = vi.hoisted(() => "en" as const);

vi.mock("@/components/LanguageProvider", async () => {
  const { translate, translateCount, translateServerText } = await import("@/lib/i18n");
  return {
    useLanguage: () => ({
      language: "en", locale: "en-GB", setLanguage: () => {},
      t: (key: string, params?: Record<string, string | number>) => translate(lang, key, params),
      tn: (key: string, n: number, params?: Record<string, string | number>) => translateCount("en", key, n, params),
      ts: (text: string) => translateServerText("en", text),
      errorMessage: (_e: unknown, fallback = "common.requestFailed") => translate(lang, fallback),
    }),
  };
});
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: ["policy.read", "policy.deploy"], read_only: false }),
    previewOutboundNat: () => Promise.resolve(previewAnswer),
    previewPortForward: () => Promise.resolve(previewAnswer),
    outboundNatTwins: () => (twinsAnswer instanceof Error ? Promise.reject(twinsAnswer) : Promise.resolve(twinsAnswer)),
    portForwardTwins: () => Promise.resolve(twinsAnswer),
    getOutboundMode: () => Promise.resolve({ host_name: "fw-a", mode: "automatic", can_deploy: true }),
    portForwardManagementCheck: () => Promise.resolve({ level: "ok", findings: [] }),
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
import { OutboundNatReview } from "@/components/OutboundNatReview";
import { PortForwardReview } from "@/components/PortForwardReview";
import type { OutboundNat, PortForward } from "@/lib/api";

beforeEach(() => { forgetPermissions(); resetApprovalStore(); document.body.replaceChildren(); });
const noop = () => {};
const base = { token: "t".repeat(64), can_deploy: true, basis: "", warnings: [] as string[] };
const nat = { id: "n1", description: "rv30 nat", effective_host_ids: ["h1"], deployments: [] } as unknown as OutboundNat;
const pf = { id: "p1", description: "rv30 pf", effective_host_ids: ["h1"], deployments: [] } as unknown as PortForward;

describe("RV30 audit 5: a firewall that holds the object already", () => {
  it("an identical object is shown as linked, not as Create new, and Deploy stays available", async () => {
    previewAnswer = { ...base, hosts };
    twinsAnswer = [{ host_id: "h1", host_name: "fw-a", state: "link", code: null, params: {} }];
    render(<OutboundNatReview rule={nat} mode="preview" onClose={noop} onDeployed={noop} onChanged={noop} onRestore={noop} />);
    expect(await screen.findByTestId("firewall-twin-link")).toHaveTextContent("links it and writes nothing a second time");
    expect(screen.getByText("Exists on the firewall, will be linked")).toBeInTheDocument();
    expect(screen.queryByText("Create new")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Roll out now" })).toBeEnabled();
  });

  it("a conflict is named and holds the deploy back", async () => {
    previewAnswer = { ...base, hosts };
    twinsAnswer = [{ host_id: "h1", host_name: "fw-a", state: "conflict", code: "exists_live", params: { name: "rv30 pf" } }];
    render(<PortForwardReview rule={pf} mode="preview" onClose={noop} onDeployed={noop} onChanged={noop} onRestore={noop} />);
    expect(await screen.findByTestId("firewall-twin-conflict")).toHaveTextContent("rv30 pf");
    expect(screen.getByRole("button", { name: "Roll out now" })).toBeDisabled();
    expect(screen.getByText("Blocked")).toBeInTheDocument();                          // RV33: no "Create new" badge above a refusal
    expect(screen.queryByText("Create new")).not.toBeInTheDocument();
  });

  it("no twin: the preview is as before, and a failing hint read is no hint", async () => {
    previewAnswer = { ...base, hosts };
    twinsAnswer = new Error("boom");
    render(<OutboundNatReview rule={nat} mode="preview" onClose={noop} onDeployed={noop} onChanged={noop} onRestore={noop} />);
    expect(await screen.findByText("Create new")).toBeInTheDocument();
    expect(screen.queryByTestId("firewall-twin-link")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Roll out now" })).toBeEnabled();
  });
});
