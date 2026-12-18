import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// 1.46 V4: the form of a dnsmasq range. The IPv6 and RA sections appear with a colon in the start address, the RA parameters with an RA mode, the RA modes that cannot be
// combined are greyed out, and what the server would refuse is refused before the preview. Only what the person changed is sent.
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
const choices = (...values: string[]) => ({ value: "", options: [{ value: "", label: "None" }, ...values.map((v) => ({ value: v, label: v }))] });
const RA_MODES = ["ra-only", "slaac", "ra-names", "ra-stateless", "ra-advrouter", "off-link"];

beforeEach(() => {
  document.body.replaceChildren();
  calls.previews = [];
  current.template = {
    interface: choices("lan", "opt1"), start_addr: text(""), end_addr: text(""), subnet_mask: text(""), lease_time: text(""), domain_type: choices("range", "interface"), domain: text(""),
    set_tag: choices(), nosync: text("0"), description: text(""), mode: choices("static"), constructor: choices("lan", "opt1"), prefix_len: text(""),
    ra_mode: { value: "", options: RA_MODES.map((v) => ({ value: v, label: v })) }, ra_priority: choices("high", "low"), ra_mtu: text(""), ra_interval: text(""), ra_router_lifetime: text(""),
  };
  current.item = {};
});

const byLabel = (key: string) =>      // the label also holds the text of its tooltip, and the label element itself matches as well: take the control
  screen.getAllByLabelText(new RegExp(`^${key}`)).find((e) => e.tagName === "INPUT" || e.tagName === "SELECT") as HTMLInputElement;
const startInput = () => byLabel("network.field.start_addr");
const boxes = (field: string) => Array.from(screen.getByTestId(`multiselect-${field}`).querySelectorAll("input[type=checkbox]")) as HTMLInputElement[];
const open = () => render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dhcp_range" action="add" onClose={() => {}} onDone={() => {}} />);

describe("the change dialog of a dnsmasq range", () => {
  it("shows the plain fields and no IPv6 or RA section for an IPv4 start address", async () => {
    open();
    await screen.findByText("network.field.start_addr");
    fireEvent.change(startInput(), { target: { value: "192.0.2.10" } });
    expect(screen.queryByTestId("field-group-ipv6")).toBeNull();
    expect(screen.queryByTestId("field-group-ra")).toBeNull();
    expect(screen.getByTestId("multiselect-mode")).toBeInTheDocument();      // static is valid for IPv4
  });

  it("shows the IPv6 section with a colon, the RA section with the RA mode, and the RA parameters only once a mode is chosen", async () => {
    open();
    await screen.findByText("network.field.start_addr");
    fireEvent.change(startInput(), { target: { value: "::1000" } });
    expect(screen.getByTestId("field-group-ipv6").textContent).toContain("network.field.constructor");
    const ra = screen.getByTestId("field-group-ra");
    expect(ra.textContent).toContain("network.group.ra");
    expect(ra.textContent).not.toContain("network.field.ra_mtu");
    fireEvent.click(boxes("ra_mode")[1]);      // slaac
    expect(screen.getByTestId("field-group-ra").textContent).toContain("network.field.ra_mtu");
    expect(screen.getByTestId("field-group-ra").textContent).toContain("network.field.ra_router_lifetime");
    fireEvent.change(startInput(), { target: { value: "192.0.2.10" } });
    expect(screen.queryByTestId("field-group-ra")).toBeNull();
  });

  it("greys out the RA modes that cannot be chosen together with the ones chosen now", async () => {
    open();
    await screen.findByText("network.field.start_addr");
    fireEvent.change(startInput(), { target: { value: "::1000" } });
    expect(boxes("ra_mode").every((b) => !b.disabled)).toBe(true);
    fireEvent.click(boxes("ra_mode")[1]);      // slaac: ra-only, ra-advrouter and off-link are out, ra-names and ra-stateless stay
    expect(boxes("ra_mode").map((b) => b.disabled)).toEqual([true, false, false, false, true, true]);
    fireEvent.click(boxes("ra_mode")[1]);      // chosen again off: everything is open again
    expect(boxes("ra_mode").every((b) => !b.disabled)).toBe(true);
    fireEvent.click(boxes("ra_mode")[0]);      // ra-only alone: every other mode is out
    expect(boxes("ra_mode").map((b) => b.disabled)).toEqual([false, true, true, true, true, true]);
  });

  it("sends the chosen modes as a comma list and only the fields that were filled", async () => {
    open();
    await screen.findByText("network.field.start_addr");
    fireEvent.change(startInput(), { target: { value: "::1000" } });
    fireEvent.change(byLabel("network.field.end_addr"), { target: { value: "::2000" } });
    fireEvent.change(byLabel("network.field.interface"), { target: { value: "opt1" } });
    fireEvent.change(byLabel("network.field.constructor"), { target: { value: "opt1" } });
    fireEvent.click(boxes("ra_mode")[2]);      // ra-names
    fireEvent.click(boxes("ra_mode")[1]);      // slaac
    fireEvent.change(byLabel("network.field.ra_interval"), { target: { value: "10" } });
    fireEvent.change(byLabel("network.field.ra_router_lifetime"), { target: { value: "30" } });
    fireEvent.click(screen.getByRole("button", { name: "network.change.toPreview" }));
    await screen.findByText("network.change.col.field");
    expect(calls.previews).toEqual([{ kind: "dhcp_range", action: "add", uuid: undefined, fields: {
      interface: "opt1", start_addr: "::1000", end_addr: "::2000", nosync: "0", constructor: "opt1", ra_mode: "ra-names,slaac", ra_interval: "10", ra_router_lifetime: "30" } }]);
  });

  it("does not send the RA fields of an IPv4 range, even when they were filled before the start address changed", async () => {
    open();
    await screen.findByText("network.field.start_addr");
    fireEvent.change(startInput(), { target: { value: "::1000" } });
    fireEvent.click(boxes("ra_mode")[1]);
    fireEvent.change(startInput(), { target: { value: "192.0.2.10" } });
    fireEvent.change(byLabel("network.field.end_addr"), { target: { value: "192.0.2.20" } });
    fireEvent.click(screen.getByRole("button", { name: "network.change.toPreview" }));
    await screen.findByText("network.change.col.field");
    expect(calls.previews[0].fields).toEqual({ start_addr: "192.0.2.10", end_addr: "192.0.2.20", nosync: "0" });
  });

  it("refuses an RA number the server would refuse, with the hint of the field, before the preview", async () => {
    open();
    await screen.findByText("network.field.start_addr");
    fireEvent.change(startInput(), { target: { value: "::1000" } });
    fireEvent.click(boxes("ra_mode")[1]);
    fireEvent.change(byLabel("network.field.ra_mtu"), { target: { value: "1000" } });
    expect((await screen.findByRole("alert")).textContent).toBe("network.hint.raMtu");
    expect((screen.getByRole("button", { name: "network.change.toPreview" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(byLabel("network.field.ra_mtu"), { target: { value: "1500" } });
    fireEvent.change(byLabel("network.field.ra_router_lifetime"), { target: { value: "30" } });      // below the default interval of 60
    expect((await screen.findByRole("alert")).textContent).toBe("network.hint.raLifetime");
  });
});
