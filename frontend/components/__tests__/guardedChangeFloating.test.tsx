import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// Plugin 0.1.41: the rule form offers floating rules (all interfaces / several) and both directions, and warns before
// the firewall would refuse (inbound elsewhere) or the rule would silently miss (outbound source behind NAT).
const s = vi.hoisted(() => ({ preview: vi.fn() }));
vi.mock("@/lib/api", () => ({
  api: {
    guardedChangeInterfaces: () => Promise.resolve({ supported: true, interfaces: [
      { name: "lan", descr: "LAN", device: "vtnet1_vlan10" }, { name: "wan", descr: "WAN", device: "vtnet0" }, { name: "opt1", descr: "DMZ", device: "vtnet2" }] }),
    getHostNetwork: () => Promise.reject(new Error("no right")),
    getHostAliases: () => Promise.resolve([
      { name: "HAND_MADE", type: "host", description: "", content: "198.18.110.61", enabled: true },
      { name: "OURS", type: "host", description: "", content: "198.18.110.62", enabled: true, managed: true }]),
    guardedChangeRules: () => Promise.resolve({ rows: [
      { uuid: "11111111-2222-3333-4444-555555555555", sequence: "50", enabled: "1", action: "block", interface: "lan", direction: "in", protocol: "TCP",
        source_net: "any", destination_net: "198.18.110.61", destination_port: "18087", description: "local", log: "1", managed_rule_id: null },
      { uuid: "99999999-2222-3333-4444-555555555555", sequence: "51", enabled: "1", action: "pass", interface: "lan", direction: "in", protocol: "TCP",
        source_net: "any", destination_net: "198.18.110.61", destination_port: "443", description: "central", log: "1", managed_rule_id: "r1" }] }),
    guardedChangeRollouts: () => Promise.resolve([]),
    me: () => Promise.resolve({ authenticated: true, username: "x", role: "admin", permissions: [] }),
    guardedChangeStartNotes: () => Promise.resolve({ notes: [] }),
    guardedChangePreview: (...a: unknown[]) => { s.preview(...a); return Promise.resolve({ supported: true, type: "rule", notes: [
      "outbound: the rule decides traffic LEAVING the firewall on vtnet0 - the post-tests show its effect only if the test flow leaves there",
      "floating: the rule is loaded before all interface rules"] }); },
  },
}));
vi.mock("@/lib/approval", async (orig) => ({ ...(await orig<typeof import("@/lib/approval")>()), useApprovalSummary: () => ({ requires: () => false }) }));

import { ChangeTab } from "@/components/guarded-change/ChangeTab";

const PROFILE = { id: "p1", host_id: "h1", name: "LAN", source_iface: "vtnet1_vlan10", test_ip: "198.18.102.195", window_seconds: 120,
  probes: [], created_by: "x", created_at: "", updated_at: "" };

beforeEach(() => { s.preview.mockReset(); document.body.replaceChildren(); });

async function renderSet() {
  renderTab();
  fireEvent.change(screen.getByLabelText("guarded_change.ui.changeType"), { target: { value: "set" } });
  const pick = await screen.findByLabelText("guarded_change.ruleToChange");
  await waitFor(() => expect(pick.querySelectorAll("option").length).toBe(3));
  fireEvent.change(pick, { target: { value: "11111111-2222-3333-4444-555555555555" } });
}

function renderTab() {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return render(<ChangeTab hostId="h1" profiles={[PROFILE as any]} disabled={false} readOnlyProfiles onStarted={() => {}} onProfilesChanged={() => {}} />);
}
const select = (label: string) => screen.getByLabelText(label) as HTMLSelectElement;

describe("Guarded Change rule form: floating and outbound", () => {
  it("several interfaces become one comma list, both directions are offered", async () => {
    await renderSet();
    await waitFor(() => expect(select("interface").querySelectorAll("option").length).toBeGreaterThan(3));
    fireEvent.change(select("interface"), { target: { value: "__floating_multi" } });
    const box = await screen.findByTestId("gc-floating-ifaces");
    const preview = screen.getByRole("button", { name: "guarded_change.preview" });
    expect(preview).toBeDisabled();                                   // fewer than two interfaces chosen
    fireEvent.click(box.querySelectorAll("input")[0]); fireEvent.click(box.querySelectorAll("input")[1]);
    fireEvent.change(select("direction"), { target: { value: "any" } });
    fireEvent.click(preview);
    await waitFor(() => expect(s.preview).toHaveBeenCalled());
    const rule = s.preview.mock.calls[0][1].change.rule;
    expect(rule.interface).toBe("lan,wan");
    expect(rule.direction).toBe("any");
    expect(await screen.findByText(/guarded_change.previewNote.outbound/)).toBeTruthy();
    expect(screen.getByText("guarded_change.previewNote.floating")).toBeTruthy();
  });

  it("floating on all interfaces sends an empty interface", async () => {
    await renderSet();
    await waitFor(() => expect(select("interface").querySelectorAll("option").length).toBeGreaterThan(3));
    fireEvent.change(select("interface"), { target: { value: "__floating_all" } });
    fireEvent.click(screen.getByRole("button", { name: "guarded_change.preview" }));
    await waitFor(() => expect(s.preview).toHaveBeenCalled());
    expect(s.preview.mock.calls[0][1].change.rule.interface).toBe("");
  });

  it("warns about an inbound rule on another interface and an outbound WAN rule with a LAN source", async () => {
    await renderSet();
    await waitFor(() => expect(select("interface").querySelectorAll("option").length).toBeGreaterThan(3));
    fireEvent.change(select("interface"), { target: { value: "wan" } });
    expect(await screen.findByText(/guarded_change.ui.ruleInboundElsewhere/)).toBeTruthy();
    fireEvent.change(select("direction"), { target: { value: "out" } });
    expect(screen.queryByText(/guarded_change.ui.ruleInboundElsewhere/)).toBeNull();
    fireEvent.change(screen.getByLabelText("source_net"), { target: { value: "198.18.102.0/24" } });
    expect(screen.getByText(/guarded_change.ui.ruleOutboundNat/)).toBeTruthy();
  });
});


describe("Guarded Change page: rules live on the rules page", () => {
  it("new rule points to the rules page, a rule OPNexus manages cannot be picked", async () => {
    renderTab();
    expect(await screen.findByTestId("gc-rules-on-rules-page")).toBeTruthy();
    expect(screen.getByRole("link", { name: "guarded_change.ui.openRulesPage" }).getAttribute("href")).toBe("/rules");
    fireEvent.change(screen.getByLabelText("guarded_change.ui.changeType"), { target: { value: "set" } });
    const pick = await screen.findByLabelText("guarded_change.ruleToChange");
    await waitFor(() => expect(pick.querySelectorAll("option").length).toBe(3));
    const central = Array.from(pick.querySelectorAll("option")).find(o => o.textContent?.includes("central"))!;
    expect((central as HTMLOptionElement).disabled).toBe(true);
    expect(central.textContent).toContain("guarded_change.ui.managedRule");
  });
});

describe("Guarded Change alias form", () => {
  it("an alias OPNexus manages is named as such and cannot be picked, like a managed rule", async () => {
    renderTab();
    fireEvent.change(screen.getByLabelText("guarded_change.ui.changeType"), { target: { value: "alias" } });
    const pick = await screen.findByLabelText("guarded_change.aliasToChange");
    await waitFor(() => expect(pick.querySelectorAll("option").length).toBe(3));
    const [, hand, ours] = Array.from(pick.querySelectorAll("option"));
    expect(hand.disabled).toBe(false);
    expect(ours.disabled).toBe(true);
    expect(ours.textContent).toContain("guarded_change.ui.managedAlias");
  });
});
