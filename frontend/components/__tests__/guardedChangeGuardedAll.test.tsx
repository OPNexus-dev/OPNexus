import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// "Deploy guarded" on the rules page: every changed firewall with the plugin and a default test profile gets the rule through
// Guarded Change - one operation for one firewall, a rollout (one after the other) for several; the rest is named.
const s = vi.hoisted(() => ({ start: vi.fn(), rollout: vi.fn(), notes: [] as { code: string; port?: number }[] | null, basic: false }));
vi.mock("@/lib/api", () => ({
  api: {
    me: () => Promise.resolve({ authenticated: true, username: "x", role: "admin", permissions: ["guarded_change.operate", "policy.deploy"] }),
    guardedChangeProfiles: () => Promise.resolve([
      { id: "p1", host_id: "h1", name: "LAN fw1", is_default: true }, { id: "p2", host_id: "h2", name: "LAN fw2", is_default: false },
      { id: "p2b", host_id: "h2", name: "other fw2", is_default: false }, { id: "p3", host_id: "h3", name: "LAN fw3", is_default: true }]),
    guardedChangeCapability: (h: string) => Promise.resolve(h === "h4" ? { reachable: false, supported: false, problems: ["404"] }
      : h === "h5" || h === "h6" ? { reachable: true, supported: false, problems: ["Plugin 0.1.53 ist zu alt"] }
      : { reachable: true, supported: true, problems: [], ...(s.basic ? { info: { levels: ["basic", "full"] } } : {}) }),
    guardedChangeStartNotes: () => s.notes ? Promise.resolve({ notes: s.notes }) : Promise.reject(new Error("not answered")),
    guardedChangeRuleChange: (h: string, _r: string, seq?: string) => Promise.resolve({ change: { op: "add", rule: { action: "block", sequence: seq ?? "" } }, deployment: null, normal_deploy_open: false, suggested_sequence: "1", unsupported: h === "h6" ? "inet46" : null }),
    guardedChangeStart: (...a: unknown[]) => { s.start(...a); return Promise.resolve({ id: "op1" }); },
    guardedChangeRolloutStart: (...a: unknown[]) => { s.rollout(...a); return Promise.resolve({ id: "ro1" }); },
  },
}));
vi.mock("@/lib/approval", async (orig) => ({ ...(await orig<typeof import("@/lib/approval")>()), useApprovalSummary: () => ({ requires: () => false }) }));

import { GuardedDeployAll } from "@/components/guarded-change/GuardedDeploy";
import { forgetPermissions } from "@/lib/usePermissions";

beforeEach(() => { s.start.mockReset(); s.rollout.mockReset(); s.notes = []; s.basic = false; forgetPermissions(); document.body.replaceChildren(); });

describe("Deploy guarded on the rules page", () => {
  it("one ready firewall: one operation with the default profile and the rule as source", async () => {
    render(<GuardedDeployAll ruleId="r1" hosts={[{ host_id: "h1", host_name: "fw1" }, { host_id: "h2", host_name: "fw2" }, { host_id: "h4", host_name: "fw4" }]} />);
    expect(await screen.findByText(/guarded_change.guarded.hostReady/)).toBeTruthy();
    expect(screen.getByText(/guarded_change.guarded.host_no_profile/)).toBeTruthy();       // fw2: two profiles, none default
    expect(screen.getByText(/guarded_change.guarded.host_no_plugin/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "guarded_change.guarded.allStart" }));
    await waitFor(() => expect(s.start).toHaveBeenCalled());
    const [host, body] = s.start.mock.calls[0] as [string, { profile_id: string; source_rule_id: string; change: { rule: { sequence: string } } }];
    expect(host).toBe("h1");
    expect(body.profile_id).toBe("p1");
    expect(body.source_rule_id).toBe("r1");
    expect(body.change.rule.sequence).toBe("1");
    expect(s.rollout).not.toHaveBeenCalled();
  });

  it("an installed plugin that cannot be used here is not called missing, and IPv4+IPv6 is said before anything about the plugin", async () => {
    render(<GuardedDeployAll ruleId="r1" hosts={[{ host_id: "h5", host_name: "fw5" }, { host_id: "h6", host_name: "fw6" }]} />);
    expect(await screen.findByText(/guarded_change.guarded.host_unusable/)).toBeTruthy();
    expect(screen.getByText(/guarded_change.guarded.host_hybrid/)).toBeTruthy();
    expect(screen.queryByText(/guarded_change.guarded.host_no_plugin/)).toBeNull();
  });

  it("several ready firewalls: one rollout, one after the other", async () => {
    render(<GuardedDeployAll ruleId="r1" hosts={[{ host_id: "h1", host_name: "fw1" }, { host_id: "h3", host_name: "fw3" }]} />);
    const button = await screen.findByRole("button", { name: "guarded_change.guarded.allStartMany" });
    await waitFor(() => expect(button).not.toBeDisabled());
    fireEvent.click(button);
    await waitFor(() => expect(s.rollout).toHaveBeenCalled());
    const body = s.rollout.mock.calls[0][0] as { mode: string; steps: { profile_id: string; source_rule_id: string }[] };
    expect(body.mode).toBe("sequential");
    expect(body.steps.map(x => x.profile_id)).toEqual(["p1", "p3"]);
    expect(body.steps.every(x => x.source_rule_id === "r1")).toBe(true);
  });

  // Review of 1.48, F4: this dialog never warned about a rule on the management port, and auto-keep could keep it.
  const two = () => render(<GuardedDeployAll ruleId="r1" hosts={[{ host_id: "h1", host_name: "fw1" }, { host_id: "h3", host_name: "fw3" }]} />);

  it("basic protection without a management port: auto-keep is offered and sent", async () => {
    s.basic = true;
    two();
    fireEvent.click(await screen.findByRole("radio", { name: "guarded_change.basic.level" }));
    fireEvent.click(await screen.findByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: "guarded_change.guarded.allStartMany" }));
    await waitFor(() => expect(s.rollout).toHaveBeenCalled());
    expect((s.rollout.mock.calls[0][0] as { auto_keep?: boolean }).auto_keep).toBe(true);
    expect(screen.queryByText("guarded_change.guarded.noAutoKeep")).toBeNull();
  });

  it("a rule on the management port: warned once, no auto-keep", async () => {
    s.basic = true; s.notes = [{ code: "management_port", port: 443 }];
    two();
    fireEvent.click(await screen.findByRole("radio", { name: "guarded_change.basic.level" }));
    expect(await screen.findByText("guarded_change.notes.management_port")).toBeTruthy();
    expect(screen.getAllByText("guarded_change.notes.management_port")).toHaveLength(1);
    expect(screen.getByText("guarded_change.guarded.noAutoKeep")).toBeTruthy();
    expect(screen.queryByRole("checkbox")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "guarded_change.guarded.allStartMany" }));
    await waitFor(() => expect(s.rollout).toHaveBeenCalled());
    expect("auto_keep" in (s.rollout.mock.calls[0][0] as object)).toBe(false);
  });

  it("the notes could not be asked: no auto-keep either", async () => {
    s.basic = true; s.notes = null;
    two();
    fireEvent.click(await screen.findByRole("radio", { name: "guarded_change.basic.level" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "guarded_change.guarded.allStartMany" })).not.toBeDisabled());
    expect(screen.queryByRole("checkbox")).toBeNull();
  });
});
