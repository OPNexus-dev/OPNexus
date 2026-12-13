import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// The change dialog for a settings object (dnsmasq, Unbound; P2-16/P2-17): one object per firewall, so an edit has no uuid. The fields are
// dotted paths; only what the user changed is sent; a preset ("Fix in OPNexus") wins over what the firewall holds.
const calls = vi.hoisted(() => ({ items: [] as unknown[][], previews: [] as { kind: string; action: string; uuid?: string; fields: Record<string, string> }[] }));
const current = vi.hoisted(() => ({ item: {} as Record<string, string> }));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const field = (value: string) => ({ value, options: null });
  const api = {
    getNetworkTemplate: () => Promise.resolve({ strict_order: field("0"), domain_needed: field("0"), "dhcp.fqdn": field("0"), regdhcpdomain: field("lab.example") }),
    getNetworkItem: (...args: unknown[]) => Promise.resolve(calls.items.push(args)).then(() => current.item),
    previewNetworkChange: (_h: string, body: { kind: string; action: string; uuid?: string; fields: Record<string, string> }) =>
      Promise.resolve(calls.previews.push(body)).then(() => ({ token: "n".repeat(64), can_execute: true, requires_acknowledgement: false, blocks: [], risks: [], warnings: [], changes: [{ field: "strict_order", before: "0", after: "1" }] })),
    executeNetworkChange: () => Promise.resolve({ status: "applied", uuid: null, verified: true, mismatches: [], backup_id: "b1.xml" }),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    me: () => Promise.resolve({ authenticated: true, permissions: [] }),
  };
  return { ...actual, api };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import { NetworkChangeModal } from "@/components/NetworkChangeModal";

beforeEach(() => {
  document.body.replaceChildren();
  calls.items = [];
  calls.previews = [];
  current.item = { strict_order: "0", domain_needed: "0", "dhcp.fqdn": "0", regdhcpdomain: "lab.example" };
});

describe("the change dialog for a settings object", () => {
  it("reads the current settings without a uuid and sends the changed field by its dotted name, never a uuid", async () => {
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dnsmasq_settings" action="set" onClose={() => {}} onDone={() => {}} />);
    fireEvent.click(await screen.findByLabelText("network.field.strict_orderHint"));
    fireEvent.click(screen.getByRole("button", { name: "network.change.toPreview" }));
    await screen.findByText("network.change.col.field");
    expect(calls.items[0].slice(1, 2)).toEqual(["dnsmasq_settings"]);
    expect(calls.items.length).toBe(1);
    expect(calls.previews).toEqual([{ kind: "dnsmasq_settings", action: "set", uuid: undefined, fields: { strict_order: "1" } }]);
  });

  it("starts from the preset of a security fix, over what the firewall holds, and sends only what differs from the firewall", async () => {
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dnsmasq_settings" action="set" preset={{ strict_order: "1", domain_needed: "0" }} onClose={() => {}} onDone={() => {}} />);
    const box = (await screen.findByLabelText("network.field.strict_orderHint")) as HTMLInputElement;
    expect(box.checked).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "network.change.toPreview" }));
    await screen.findByText("network.change.col.field");
    expect(calls.previews[0].fields).toEqual({ strict_order: "1" });
  });
});
