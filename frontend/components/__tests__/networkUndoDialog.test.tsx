import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// "Undo" in the result of the network change dialog (plan 1.44 WP-18, J8): it opens the SAME dialog with the counter-change; nothing is
// written until that dialog is confirmed like any other change.
const mock = vi.hoisted(() => ({
  template: {} as Record<string, { value: string; options: null }>,
  item: {} as Record<string, string>,
  plan: {} as Record<string, unknown>,
  previews: [] as { kind: string; action: string; uuid?: string; fields: Record<string, string> }[],
  executed: [] as { kind: string; action: string; uuid?: string; fields: Record<string, string> }[],
  acknowledged: [] as boolean[],
}));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const api = {
    getNetworkTemplate: () => Promise.resolve(mock.template),
    getNetworkItem: () => Promise.resolve(mock.item),
    previewNetworkChange: (_h: string, body: { kind: string; action: string; uuid?: string; fields: Record<string, string> }) => {
      mock.previews.push(body);
      return Promise.resolve({ token: "n".repeat(64), can_execute: true, requires_acknowledgement: false, blocks: [], risks: [], warnings: [], changes: [], ...mock.plan });
    },
    executeNetworkChange: (_h: string, body: { kind: string; action: string; uuid?: string; fields: Record<string, string> }, _t: string, ack: boolean) => {
      mock.executed.push(body);
      mock.acknowledged.push(ack);
      return Promise.resolve({ status: "applied", uuid: body.uuid ?? "created-1", verified: true, mismatches: [], backup_id: "b1.xml" });
    },
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    me: () => Promise.resolve({ authenticated: true, permissions: [] }),
  };
  return { ...actual, api };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import { NetworkChangeModal } from "@/components/NetworkChangeModal";
import type { NetworkAction, NetworkKind } from "@/lib/api";

const field = (value: string) => ({ value, options: null as null });
const row = (f: string, before: string | null, after: string | null) => ({ field: f, before, after });

function open(kind: NetworkKind, action: NetworkAction, extra: { uuid?: string; preset?: Record<string, string> } = {}) {
  render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind={kind} action={action} onClose={() => {}} onDone={() => {}} {...extra} />);
}


beforeEach(() => {
  document.body.replaceChildren();
  Object.assign(mock, { template: {}, item: {}, plan: {}, previews: [], executed: [], acknowledged: [] });
});

describe("Undo in the result", () => {
  it("after a delete: opens the dialog to add the object again with its old values, and writes nothing yet", async () => {
    mock.template = { hostname: field(""), rr: field("A"), server: field(""), description: field("") };
    mock.plan = { changes: [row("hostname", "nas", null), row("server", "192.0.2.5", null), row("description", "", null)] };
    open("dns_host", "del", { uuid: "u1" });
    fireEvent.click(await screen.findByRole("button", { name: "network.change.apply" }));
    fireEvent.click(await screen.findByRole("button", { name: "network.change.undo" }));
    // the counter-change is an ordinary add dialog, filled with the old values
    expect(await screen.findByTestId("network-undo-banner")).toBeInTheDocument();
    await waitFor(() => expect((screen.getByText("network.field.hostname").closest("div")!.querySelector("input") as HTMLInputElement).value).toBe("nas"));
    expect((screen.getByText("network.field.server").closest("div")!.querySelector("input") as HTMLInputElement).value).toBe("192.0.2.5");
    expect(mock.executed).toHaveLength(1);
    expect(mock.previews).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "network.change.toPreview" }));
    await screen.findByRole("button", { name: "network.change.apply" });
    expect(mock.previews[1]).toMatchObject({ kind: "dns_host", action: "add", fields: { hostname: "nas", rr: "A", server: "192.0.2.5" } });
    expect(mock.previews[1].uuid).toBeUndefined();
    expect(mock.executed).toHaveLength(1);
  });

  it("after an add: opens the review of the delete of the created object (its uuid from the answer); the acknowledgement still has to be given", async () => {
    mock.template = { host: field(""), ip: field("") };
    open("dhcp_host", "add", { preset: { host: "host-a", ip: "192.0.2.50" } });
    fireEvent.click(await screen.findByRole("button", { name: "network.change.toPreview" }));
    mock.plan = { changes: [row("host", null, "host-a")] };
    fireEvent.click(await screen.findByRole("button", { name: "network.change.apply" }));
    // now the preview of the counter-change brings a risk
    mock.plan = { requires_acknowledgement: true, risks: [{ code: "dhcp_opnexus_address", params: { address: "192.0.2.50" } }], changes: [row("host", "host-a", null)] };
    fireEvent.click(await screen.findByRole("button", { name: "network.change.undo" }));
    await screen.findByText("network.risks.dhcp_opnexus_address");
    expect(mock.previews.at(-1)).toEqual({ kind: "dhcp_host", action: "del", uuid: "created-1", fields: {} });
    const applyButton = screen.getByRole("button", { name: "network.change.apply" });
    expect(applyButton).toBeDisabled();
    expect(mock.executed).toHaveLength(1);
    fireEvent.click(screen.getByRole("checkbox"));
    expect(applyButton).toBeDisabled();
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
    expect(applyButton).toBeEnabled();
    fireEvent.click(applyButton);
    await waitFor(() => expect(mock.executed).toHaveLength(2));
    expect(mock.executed[1]).toEqual({ kind: "dhcp_host", action: "del", uuid: "created-1", fields: {} });
    expect(mock.acknowledged).toEqual([false, true]);
  });

  it("after an edit: opens the edit dialog with the old values on top of what the firewall holds now, and sends only the fields that differ", async () => {
    mock.template = { rr: field("A"), server: field(""), description: field("") };
    mock.item = { rr: "A", server: "192.0.2.6", description: "nas" };            // what the firewall holds after the edit: only `server` changed
    mock.plan = { changes: [row("server", "192.0.2.5", "192.0.2.6")] };
    open("dns_host", "set", { uuid: "u1" });
    await waitFor(() => expect(screen.getByRole("button", { name: "network.change.toPreview" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "network.change.toPreview" }));
    fireEvent.click(await screen.findByRole("button", { name: "network.change.apply" }));
    fireEvent.click(await screen.findByRole("button", { name: "network.change.undo" }));
    await screen.findByTestId("network-undo-banner");
    await waitFor(() => expect((screen.getByText("network.field.server").closest("div")!.querySelector("input") as HTMLInputElement).value).toBe("192.0.2.5"));
    fireEvent.click(screen.getByRole("button", { name: "network.change.toPreview" }));
    await screen.findByRole("button", { name: "network.change.apply" });
    expect(mock.previews.at(-1)).toEqual({ kind: "dns_host", action: "set", uuid: "u1", fields: { server: "192.0.2.5" } });
  });

  it("a deleted host override with alias names says that the alias names do not come back", async () => {
    mock.plan = { warnings: [{ code: "dns_host_aliases_deleted", params: { count: 2 } }], changes: [row("hostname", "nas", null)] };
    open("dns_host", "del", { uuid: "u1" });
    fireEvent.click(await screen.findByRole("button", { name: "network.change.apply" }));
    await screen.findByRole("button", { name: "network.change.undo" });
    expect(screen.getByText("network.change.undoAliases")).toBeInTheDocument();
  });

  it("another delete does not say that", async () => {
    mock.plan = { changes: [row("host", "host-a", null)] };
    open("dhcp_host", "del", { uuid: "u1" });
    fireEvent.click(await screen.findByRole("button", { name: "network.change.apply" }));
    await screen.findByRole("button", { name: "network.change.undo" });
    expect(screen.queryByText("network.change.undoAliases")).toBeNull();
  });

  it("offers no undo for a kind outside the DNS and DHCP strand", async () => {
    mock.plan = { changes: [row("tag", "10", null)] };
    open("vlan", "del", { uuid: "u1" });
    fireEvent.click(await screen.findByRole("button", { name: "network.change.apply" }));
    await screen.findByText("network.change.verified");
    expect(screen.queryByRole("button", { name: "network.change.undo" })).toBeNull();
  });

  it("can be taken back again: the undo dialog offers an undo of its own", async () => {
    mock.plan = { changes: [row("host", "host-a", null)] };
    open("dhcp_host", "del", { uuid: "u1" });
    fireEvent.click(await screen.findByRole("button", { name: "network.change.apply" }));
    mock.template = { host: field("") };
    fireEvent.click(await screen.findByRole("button", { name: "network.change.undo" }));
    fireEvent.click(await screen.findByRole("button", { name: "network.change.toPreview" }));
    mock.plan = { changes: [row("host", null, "host-a")] };
    fireEvent.click(await screen.findByRole("button", { name: "network.change.apply" }));
    expect(await screen.findByRole("button", { name: "network.change.undo" })).toBeInTheDocument();
  });
});
