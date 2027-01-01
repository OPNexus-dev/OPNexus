import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// Review 1.48: vip/CARP, gateway, vlan_interface, interface_ip and wireguard_peer are offered only while the "experimental"
// switch is on (the server refuses them otherwise). Review M13: notes about the change stand next to the start button.
const s = vi.hoisted(() => ({ notes: vi.fn() }));
vi.mock("@/lib/api", () => ({
  api: {
    me: () => Promise.resolve({ authenticated: true, username: "x", role: "admin", permissions: ["guarded_change.read", "guarded_change.write", "guarded_change.operate"] }),
    guardedChangeInterfaces: () => Promise.resolve({ supported: true, interfaces: [] }),
    getHostNetwork: () => Promise.reject(new Error("no right")),
    guardedChangeRules: () => Promise.resolve({ rows: [{ uuid: "11111111-2222-3333-4444-555555555555", sequence: "50", enabled: "1", action: "block", interface: "lan",
      direction: "in", protocol: "TCP", source_net: "any", destination_net: "198.18.110.61", destination_port: "443", description: "local", log: "1", managed_rule_id: null }] }),
    guardedChangeStartNotes: (...a: unknown[]) => { s.notes(...a); return Promise.resolve({ notes: [{ code: "management_port", port: 443 }] }); },
  },
}));
vi.mock("@/lib/approval", async (orig) => ({ ...(await orig<typeof import("@/lib/approval")>()), useApprovalSummary: () => ({ requires: () => false }) }));

import { ChangeTab } from "@/components/guarded-change/ChangeTab";
import { CapabilityView } from "@/components/guarded-change/HostStatus";
import { resetGuardedChangeSwitch, setGuardedChangeEnabled, setGuardedChangeExperimentalState } from "@/lib/guardedChangeNav";

const PROFILE = { id: "p1", host_id: "h1", name: "LAN", source_iface: "vtnet1", test_ip: "198.18.102.195", window_seconds: 120,
  probes: [], created_by: "x", created_at: "", updated_at: "" };
const EXPERIMENTAL = ["gateway", "interface", "vlan", "vip", "wireguard"];

beforeEach(() => { s.notes.mockReset(); document.body.replaceChildren(); resetGuardedChangeSwitch(); setGuardedChangeEnabled(true); });

function renderTab() {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  render(<ChangeTab hostId="h1" profiles={[PROFILE as any]} disabled={false} readOnlyProfiles onStarted={() => {}} onProfilesChanged={() => {}} />);
  return screen.getByLabelText("guarded_change.ui.changeType") as HTMLSelectElement;
}
const offered = (select: HTMLSelectElement) => Array.from(select.querySelectorAll("option")).map(o => o.value);

describe("Guarded Change experimental change types", () => {
  it("switched off (the default): only rules, alias and route are offered", () => {
    const select = renderTab();
    expect(offered(select)).toEqual(["add", "set", "delete", "alias", "route"]);
    expect(screen.getByRole("link", { name: "guarded_change.ui.moreKindsLink" }).getAttribute("href")).toBe("/settings/guarded-change");
  });

  it("switched on: the others are offered and marked; switching off drops a chosen one", async () => {
    const select = renderTab();
    act(() => setGuardedChangeExperimentalState(true));
    await waitFor(() => expect(offered(select)).toContain("vip"));
    const marked = Array.from(select.querySelectorAll("option")).filter(o => o.textContent?.includes("guarded_change.ui.experimental")).map(o => o.value);
    expect(marked.sort()).toEqual([...EXPERIMENTAL].sort());
    fireEvent.change(select, { target: { value: "vip" } });
    act(() => setGuardedChangeExperimentalState(false));
    await waitFor(() => expect(select.value).toBe("add"));
    expect(offered(select)).not.toContain("vip");
  });

  it("shows the server's note about the change and the limits next to the start button", async () => {
    const select = renderTab();
    fireEvent.change(select, { target: { value: "delete" } });
    const pick = await screen.findByLabelText("guarded_change.ruleToDelete");
    await waitFor(() => expect(pick.querySelectorAll("option").length).toBe(2));
    expect(screen.getByText("guarded_change.notes.limits")).toBeTruthy();
    expect(s.notes).not.toHaveBeenCalled();                              // nothing chosen yet: nothing to ask about
    fireEvent.change(pick, { target: { value: "11111111-2222-3333-4444-555555555555" } });
    expect(await screen.findByText("guarded_change.notes.management_port", {}, { timeout: 3000 })).toBeTruthy();
    expect(s.notes.mock.calls[0][1].change).toEqual({ op: "delete", uuid: "11111111-2222-3333-4444-555555555555", rule: {} });
  });
});

describe("Guarded Change live alarms (plugin 0.1.46)", () => {
  it("shows what the firewall can only say when asked, once per kind", () => {
    render(<CapabilityView hostId="h1" ifaces={[]} readOnly onRetest={() => {}} cap={{ reachable: true, supported: true, problems: [],
      info: { live_alarms: [{ alert: "disk_full", op_id: "a" }, { alert: "disk_full", op_id: "b" }] } }} />);
    expect(screen.getAllByRole("alert")).toHaveLength(1);
    expect(screen.getByRole("alert").textContent).toBe("disk_full");   // (the test language has no texts)
  });
});
