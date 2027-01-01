import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// "Remove guarded" on the rules page: the rule is taken off a firewall through Guarded Change (delete of the UUID OPNexus knows there),
// with the firewall's default profile; a firewall without the deployment or without a default profile cannot be started.
const s = vi.hoisted(() => ({ start: vi.fn(), rollout: vi.fn() }));
vi.mock("@/lib/api", () => ({
  api: {
    me: () => Promise.resolve({ authenticated: true, username: "x", role: "admin", permissions: ["guarded_change.operate", "policy.deploy"] }),
    guardedChangeProfiles: () => Promise.resolve([{ id: "p1", host_id: "h1", name: "Grundtest", is_default: true }, { id: "p2", host_id: "h2", name: "A", is_default: false }, { id: "p2b", host_id: "h2", name: "B", is_default: false }, { id: "p3", host_id: "h3", name: "C", is_default: true }, { id: "p4", host_id: "h4", name: "D", is_default: true }]),
    guardedChangeCapability: () => Promise.resolve({ reachable: true, supported: true, problems: [] }),
    guardedChangeRuleRemovalChange: (h: string) => Promise.resolve(h === "h3"
      ? { change: null, deployment: null, normal_deploy_open: false }
      : { change: { op: "delete", uuid: "u-1" }, deployment: { status: "success", uuid: "u-1" }, normal_deploy_open: false }),
    guardedChangeStart: (...a: unknown[]) => { s.start(...a); return Promise.resolve({ id: "op1" }); },
    guardedChangeRolloutStart: (...a: unknown[]) => { s.rollout(...a); return Promise.resolve({ id: "ro1" }); },
  },
}));
vi.mock("@/lib/approval", async (orig) => ({ ...(await orig<typeof import("@/lib/approval")>()), useApprovalSummary: () => ({ requires: () => false }) }));

import { GuardedRemoveButton } from "@/components/guarded-change/GuardedRemove";
import { forgetPermissions } from "@/lib/usePermissions";

beforeEach(() => { s.start.mockReset(); s.rollout.mockReset(); forgetPermissions(); document.body.replaceChildren(); });

describe("Remove guarded on the rules page", () => {
  it("nothing to show when the rule is deployed nowhere", () => {
    const { container } = render(<GuardedRemoveButton ruleId="r1" ruleName="x" hosts={[]} />);
    expect(container.textContent).toBe("");
  });

  it("starts the removal with the default profile; the rule is the source and the action says remove", async () => {
    render(<GuardedRemoveButton ruleId="r1" ruleName="Block 18085" hosts={[{ host_id: "h1", host_name: "fw1" }]} />);
    fireEvent.click(await screen.findByRole("button", { name: "guarded_change.guardedRemove.button" }));
    const go = await screen.findByRole("button", { name: "guarded_change.guardedRemove.start" }, { timeout: 5000 });
    await waitFor(() => expect(go).not.toBeDisabled());
    fireEvent.click(go);
    await waitFor(() => expect(s.start).toHaveBeenCalled());
    const [host, body] = s.start.mock.calls[0] as [string, Record<string, unknown>];
    expect(host).toBe("h1");
    expect(body).toMatchObject({ profile_id: "p1", change: { op: "delete", uuid: "u-1" }, source_rule_id: "r1", source_rule_action: "remove" });
    expect(await screen.findByText("guarded_change.guardedRemove.started", {}, { timeout: 5000 })).toBeTruthy();
  });

  it("no default profile or not deployed there: named, no start button", async () => {
    render(<GuardedRemoveButton ruleId="r1" ruleName="x" hosts={[{ host_id: "h2", host_name: "fw2" }, { host_id: "h3", host_name: "fw3" }]} />);
    fireEvent.click(await screen.findByRole("button", { name: "guarded_change.guardedRemove.button" }));
    expect(await screen.findByText(/guarded_change.guardedRemove.host_no_profile/, {}, { timeout: 5000 })).toBeTruthy();
    expect(await screen.findByText(/guarded_change.guardedRemove.host_gone/, {}, { timeout: 5000 })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "guarded_change.guardedRemove.start" })).toBeNull();
  });
  it("delete guarded: one rollout over every firewall (one after the other), the rule named for the deletion afterwards", async () => {
    render(<GuardedRemoveButton ruleId="r1" ruleName="Block 18085" hosts={[{ host_id: "h1", host_name: "fw1" }, { host_id: "h4", host_name: "fw4" }]} />);
    fireEvent.click(await screen.findByRole("button", { name: "guarded_change.guardedRemove.button" }));
    const go = await screen.findByRole("button", { name: "guarded_change.guardedRemove.deleteStartMany" }, { timeout: 5000 });
    await waitFor(() => expect(go).not.toBeDisabled());
    fireEvent.click(go);
    await waitFor(() => expect(s.rollout).toHaveBeenCalled());
    const body = s.rollout.mock.calls[0][0] as { mode: string; delete_rule_after: string; steps: Record<string, unknown>[] };
    expect(body.mode).toBe("sequential");
    expect(body.delete_rule_after).toBe("r1");
    expect(body.steps.map(x => x.profile_id)).toEqual(["p1", "p4"]);
    expect(body.steps.every(x => x.source_rule_id === "r1" && x.source_rule_action === "remove")).toBe(true);
    expect(s.start).not.toHaveBeenCalled();
    expect(await screen.findByText("guarded_change.guardedRemove.deleteStarted", {}, { timeout: 5000 })).toBeTruthy();
  });

  it("delete guarded is not offered while a firewall cannot do it (no default profile)", async () => {
    render(<GuardedRemoveButton ruleId="r1" ruleName="x" hosts={[{ host_id: "h1", host_name: "fw1" }, { host_id: "h2", host_name: "fw2" }]} />);
    fireEvent.click(await screen.findByRole("button", { name: "guarded_change.guardedRemove.button" }));
    expect(await screen.findByText("guarded_change.guardedRemove.deleteNotAll", {}, { timeout: 5000 })).toBeTruthy();
    expect((screen.getByRole("button", { name: "guarded_change.guardedRemove.deleteStart" }) as HTMLButtonElement).disabled).toBe(true);
  });
});
