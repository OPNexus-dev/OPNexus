import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// 1.46 S1/S2: a settings form with many fields shows them under General / Advanced (and DHCP for dnsmasq); Advanced starts folded unless a preset or an edit lies inside it.
// Only what the person changed is sent, folded or not.
const calls = vi.hoisted(() => ({ previews: [] as { kind: string; action: string; fields: Record<string, string> }[] }));
const current = vi.hoisted(() => ({ item: {} as Record<string, string>, template: {} as Record<string, { value: string; options: null | { value: string; label: string }[] }> }));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const api = {
    getNetworkTemplate: () => Promise.resolve(current.template),
    getNetworkItem: () => Promise.resolve(current.item),
    previewNetworkChange: (_h: string, body: { kind: string; action: string; fields: Record<string, string> }) =>
      Promise.resolve(calls.previews.push(body)).then(() => ({ token: "n".repeat(64), can_execute: true, requires_acknowledgement: false, blocks: [], risks: [], warnings: [], changes: [{ field: "x", before: "0", after: "1" }] })),
    executeNetworkChange: () => Promise.resolve({ status: "applied", uuid: null, verified: true, mismatches: [], backup_id: "b1.xml" }),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    me: () => Promise.resolve({ authenticated: true, permissions: [] }),
  };
  return { ...actual, api };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import { NetworkChangeModal } from "@/components/NetworkChangeModal";

const text = (value: string) => ({ value, options: null });

beforeEach(() => {
  document.body.replaceChildren();
  calls.previews = [];
  current.template = {
    "general.dnssec": text("0"), "general.dns64prefix": text(""), "general.local_zone_type": { value: "transparent", options: [{ value: "transparent", label: "transparent" }, { value: "deny", label: "deny" }] },
    "advanced.hideidentity": text("0"), "advanced.cachemaxttl": text(""), "advanced.outgoingrange": text(""),
  };
  current.item = { "general.dnssec": "0", "general.dns64prefix": "", "general.local_zone_type": "transparent", "advanced.hideidentity": "0", "advanced.cachemaxttl": "", "advanced.outgoingrange": "" };
});

describe("the change dialog of a settings form with groups", () => {
  it("shows General open and Advanced folded, both with their fields", async () => {
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="unbound_settings" action="set" onClose={() => {}} onDone={() => {}} />);
    await screen.findByLabelText("network.field.general.dnssecHint");
    const general = screen.getByTestId("field-group-general");
    const advanced = screen.getByTestId("field-group-advanced") as HTMLDetailsElement;
    expect(general.tagName).toBe("SECTION");
    expect(general.textContent).toContain("network.group.general");
    expect(general.textContent).toContain("network.field.general.dns64prefix");
    expect(advanced.tagName).toBe("DETAILS");
    expect(advanced.open).toBe(false);
    expect(advanced.textContent).toContain("network.field.advanced.cachemaxttl");
    expect(advanced.textContent).toContain("network.group.advanced");
  });

  it("opens Advanced by itself when a preset names a field in it", async () => {
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="unbound_settings" action="set" preset={{ "advanced.hideidentity": "1" }} onClose={() => {}} onDone={() => {}} />);
    await screen.findByLabelText("network.field.general.dnssecHint");
    expect((screen.getByTestId("field-group-advanced") as HTMLDetailsElement).open).toBe(true);
  });

  it("sends a field of the folded group and only that one, by its dotted name", async () => {
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="unbound_settings" action="set" onClose={() => {}} onDone={() => {}} />);
    await screen.findByLabelText("network.field.general.dnssecHint");
    const [, maxTtl] = Array.from(document.querySelectorAll("[data-testid=field-group-advanced] input[type=text]")) as HTMLInputElement[];      // the order of the table: outgoingrange, cachemaxttl
    fireEvent.change(maxTtl, { target: { value: "3600" } });
    fireEvent.click(screen.getByRole("button", { name: "network.change.toPreview" }));
    await screen.findByText("network.change.col.field");
    expect(calls.previews).toEqual([{ kind: "unbound_settings", action: "set", uuid: undefined, fields: { "advanced.cachemaxttl": "3600" } }]);
  });

  it("refuses a number the server would refuse, before the preview, with the hint of the field", async () => {
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="unbound_settings" action="set" onClose={() => {}} onDone={() => {}} />);
    await screen.findByLabelText("network.field.general.dnssecHint");
    const inputs = Array.from(document.querySelectorAll("[data-testid=field-group-advanced] input[type=text]")) as HTMLInputElement[];
    fireEvent.change(inputs[0], { target: { value: "0" } });      // outgoingrange: 0 is not allowed
    expect((await screen.findByRole("alert")).textContent).toBe("network.hint.dnsOutgoingRange");
  });

  it("keeps a form without groups flat", async () => {
    current.template = { host: text(""), domain: text("") };
    current.item = {};
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dhcp_host" action="add" onClose={() => {}} onDone={() => {}} />);
    await screen.findByText("network.field.host");
    expect(screen.queryByTestId("field-group-general")).toBeNull();
    expect(screen.queryByTestId("field-group-advanced")).toBeNull();
  });
});
