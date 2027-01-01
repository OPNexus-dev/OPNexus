import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// The change dialog for the DDNS fields of a Kea subnet (1.46 V2a): the TSIG secret is a password field that is never filled in (the firewall's secret does not
// even reach the browser), "stored / not stored" comes from a flag, and "Remove the key" clears name, secret and algorithm together.
const calls = vi.hoisted(() => ({ previews: [] as { kind: string; action: string; uuid?: string; fields: Record<string, string> }[] }));
const current = vi.hoisted(() => ({ item: {} as Record<string, string> }));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const field = (value: string) => ({ value, options: null });
  const choice = (value: string, options: string[]) => ({ value, options: options.map((o) => ({ value: o, label: o || "-" })) });
  const api = {
    getNetworkTemplate: () => Promise.resolve({
      ddns_forward_zone: field(""), ddns_reverse_zone: field(""), ddns_qualifying_suffix: field(""), ddns_dns_server: field(""), ddns_dns_port: field(""),
      ddns_domain_key_name: field(""), ddns_domain_key_secret: field(""), ddns_domain_key_algorithm: choice("", ["", "hmac-sha256", "hmac-sha512"]),
      ddns_override_no_update: field("0"), ddns_override_client_update: field("0"), ddns_update_on_renew: field("0"), ddns_conflict_resolution_mode: choice("", ["", "no-check-with-dhcid"]),
    }),
    getNetworkItem: () => Promise.resolve(current.item),
    previewNetworkChange: (_h: string, body: { kind: string; action: string; uuid?: string; fields: Record<string, string> }) =>
      Promise.resolve(calls.previews.push(body)).then(() => ({ token: "n".repeat(64), can_execute: true, requires_acknowledgement: false, blocks: [], risks: [], warnings: [], changes: [{ field: "ddns_forward_zone", before: "", after: "lab.example." }] })),
    executeNetworkChange: () => Promise.resolve({ status: "applied", uuid: null, verified: true, mismatches: [], backup_id: "b1.xml" }),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    me: () => Promise.resolve({ authenticated: true, permissions: [] }),
  };
  return { ...actual, api };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import { NetworkChangeModal } from "@/components/NetworkChangeModal";
import { networkFormReady } from "@/test/networkDialog";

const held = { subnet: "192.168.77.0/24", description: "dmz", ddns_forward_zone: "", ddns_reverse_zone: "", ddns_qualifying_suffix: "", ddns_dns_server: "", ddns_dns_port: "",
  ddns_domain_key_name: "rndc-key", ddns_domain_key_algorithm: "hmac-sha256", ddns_override_no_update: "0", ddns_override_client_update: "0", ddns_update_on_renew: "0",
  ddns_conflict_resolution_mode: "", ddns_domain_key_secret_set: "1" };

async function open() {
  render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="kea_subnet_ddns" action="set" uuid="s1" onClose={() => {}} onDone={() => {}} />);
  await networkFormReady();
}
const secretInput = () => document.querySelector('input[type="password"]') as HTMLInputElement;
const textbox = (label: string) => screen.getByText(label).closest("div")!.querySelector("input") as HTMLInputElement;

beforeEach(() => {
  document.body.replaceChildren();
  calls.previews = [];
  current.item = { ...held };
});

describe("the DDNS dialog of a Kea subnet", () => {
  it("shows the secret as an empty password field and says that one is stored, from the flag only", async () => {
    await open();
    expect(document.querySelectorAll('input[type="password"]')).toHaveLength(1);
    expect(secretInput().value).toBe("");
    expect(secretInput().placeholder).toBe("network.change.keepUnchanged");
    expect(screen.getByTestId("secret-state-ddns_domain_key_secret")).toHaveTextContent("network.change.secretSet");
  });

  it("says that none is stored when the flag is 0, and then offers no empty-to-keep placeholder and no remove switch", async () => {
    current.item = { ...held, ddns_domain_key_name: "", ddns_domain_key_algorithm: "", ddns_domain_key_secret_set: "0" };
    await open();
    expect(screen.getByTestId("secret-state-ddns_domain_key_secret")).toHaveTextContent("network.change.secretNotSet");
    expect(secretInput().placeholder).toBe("");
    expect(screen.queryByLabelText("network.field.ddns_remove_keyHint")).toBeNull();
  });

  it("sends only what changed and never the secret field when it was left empty", async () => {
    await open();
    fireEvent.change(textbox("network.field.ddns_forward_zone"), { target: { value: "lab.example." } });
    fireEvent.change(textbox("network.field.ddns_dns_server"), { target: { value: "192.0.2.53" } });
    fireEvent.click(screen.getByRole("button", { name: "network.change.toPreview" }));
    await screen.findByText("network.change.col.field");
    expect(calls.previews).toEqual([{ kind: "kea_subnet_ddns", action: "set", uuid: "s1", fields: { ddns_forward_zone: "lab.example.", ddns_dns_server: "192.0.2.53" } }]);
    expect(JSON.stringify(calls.previews)).not.toContain("ddns_domain_key_secret");
  });

  it("sends a typed secret and nothing from the stored one", async () => {
    await open();
    fireEvent.change(secretInput(), { target: { value: "c2VudGluZWw=" } });
    fireEvent.click(screen.getByRole("button", { name: "network.change.toPreview" }));
    await screen.findByText("network.change.col.field");
    expect(calls.previews[0].fields).toEqual({ ddns_domain_key_secret: "c2VudGluZWw=" });
  });

  it("removes the whole key: the three fields are locked and go out empty, a typed secret is not sent", async () => {
    await open();
    fireEvent.change(secretInput(), { target: { value: "c2VudGluZWw=" } });
    fireEvent.click(screen.getByLabelText("network.field.ddns_remove_keyHint"));
    expect(secretInput().disabled).toBe(true);
    expect(textbox("network.field.ddns_domain_key_name").disabled).toBe(true);
    expect((screen.getByRole("combobox", { name: /ddns_domain_key_algorithm/ }) as HTMLSelectElement).disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "network.change.toPreview" }));
    await screen.findByText("network.change.col.field");
    expect(calls.previews[0].fields).toEqual({ ddns_domain_key_name: "", ddns_domain_key_secret: "", ddns_domain_key_algorithm: "" });
    expect(JSON.stringify(calls.previews)).not.toContain("c2VudGluZWw=");
    expect(Object.keys(calls.previews[0].fields)).not.toContain("ddns_remove_key");
  });

  it("unlocks the key fields again when the switch is turned off", async () => {
    await open();
    const box = screen.getByLabelText("network.field.ddns_remove_keyHint");
    fireEvent.click(box);
    fireEvent.click(box);
    expect(secretInput().disabled).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "network.change.toPreview" }));
    await screen.findByText("network.change.col.field");
    expect(calls.previews[0].fields).toEqual({});
  });
});
