import { fireEvent, render, screen, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// Which form fields the network change dialog offers for the DNS and DHCP kinds (1.44, chain A). The template of the firewall is mocked
// with MORE fields than the dialog may show, so a field that is wrongly (still) in the list of a kind turns up here.
const template = vi.hoisted(() => ({ current: {} as Record<string, { value: string; options: null }> }));
const item = vi.hoisted(() => ({ current: {} as Record<string, string>, asked: [] as unknown[][] }));
const preview = vi.hoisted(() => ({ current: {} as Record<string, unknown>, sent: [] as { fields: Record<string, string> }[], executed: [] as unknown[][], result: {} as Record<string, unknown> }));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const api = {
    getNetworkTemplate: () => Promise.resolve(template.current),
    getNetworkItem: (...args: unknown[]) => Promise.resolve(item.asked.push(args)).then(() => item.current),
    previewNetworkChange: (_hostId: string, body: { fields: Record<string, string> }) => Promise.resolve(preview.sent.push(body)).then(() => ({ token: "n".repeat(64), can_execute: true, requires_acknowledgement: false, blocks: [], risks: [], warnings: [], changes: [{ field: "server", before: null, after: "192.0.2.10" }], ...preview.current })),
    executeNetworkChange: (...args: unknown[]) => Promise.resolve(preview.executed.push(args)).then(() => ({ status: "applied", uuid: "u1", verified: true, mismatches: [], backup_id: "b1.xml", ...preview.result })),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    me: () => Promise.resolve({ authenticated: true, permissions: [] }),
  };
  return { ...actual, api };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import { NetworkChangeModal } from "@/components/NetworkChangeModal";
import type { NetworkKind } from "@/lib/api";

function offering(names: string[]) {
  return Object.fromEntries(names.map((n) => [n, { value: "", options: null }]));
}

async function labelsOf(kind: NetworkKind, names: string[]): Promise<string[]> {
  template.current = offering(names);
  render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind={kind} action="add" onClose={() => {}} onDone={() => {}} />);
  await screen.findByRole("button", { name: "network.change.toPreview" });
  return Array.from(document.querySelectorAll("label")).map((l) => l.textContent ?? "").filter((t) => t.startsWith("network.field."));
}

beforeEach(() => {
  item.current = {};
  item.asked.length = 0;
  document.body.replaceChildren();
  preview.current = {};
  preview.sent = [];
  preview.executed = [];
  preview.result = {};
});

describe("DNS over TLS is its own kind (F-DNS-1)", () => {
  const offered = ["enabled", "type", "domain", "server", "port", "verify", "forward_tcp_upstream", "forward_first", "description"];

  it("the forward form has neither a type nor a certificate name", async () => {
    const labels = await labelsOf("dns_forward", offered);
    expect(labels.some((l) => l.includes("network.field.type"))).toBe(false);
    expect(labels.some((l) => l.includes("network.field.verify"))).toBe(false);
    expect(labels.some((l) => l.includes("network.field.server"))).toBe(true);
  });

  it("the DoT form has the certificate name (with its hint) and no type", async () => {
    const labels = await labelsOf("dns_dot", offered);
    expect(labels.some((l) => l.includes("network.field.type"))).toBe(false);
    expect(labels.some((l) => l.includes("network.field.verify"))).toBe(true);
    expect(screen.getByRole("button", { name: "network.hint.dnsVerify" })).toBeInTheDocument();
  });
});

// F-DNS-3: a firewall that is the sync source of Unbound does not offer to repeat a DNS change on its partner.
describe("transfer to the partner after a DNS change", () => {
  async function addThroughToDone(kind: NetworkKind, haSync: unknown) {
    preview.current = { ha_sync: haSync };
    template.current = {};
    render(
      <NetworkChangeModal hostId="h1" hostName="fw-a" kind={kind} action="add" peers={[{ id: "h2", name: "fw-b" }]} onTransfer={() => {}} onClose={() => {}} onDone={() => {}} />,
    );
    fireEvent.click(await screen.findByRole("button", { name: "network.change.toPreview" }));
    fireEvent.click(await screen.findByRole("button", { name: "network.change.apply" }));
    await screen.findByText("network.change.verified");
  }

  it("offers the transfer for a DNS change when there is no sync", async () => {
    await addThroughToDone("dns_host", { role: "none", source_host: null });
    expect(screen.getByRole("button", { name: "network.change.transfer" })).toBeInTheDocument();
    expect(screen.queryByText("network.change.transferBySync")).not.toBeInTheDocument();
  });

  it("says that the sync carries it, and offers no transfer, on the sync source", async () => {
    await addThroughToDone("dns_host", { role: "source", source_host: null });
    expect(screen.queryByRole("button", { name: "network.change.transfer" })).not.toBeInTheDocument();
    expect(screen.getByText("network.change.transferBySync")).toBeInTheDocument();
  });

  it("does not say that the sync carries a dnsmasq change (the sync of Unbound is not the one of dnsmasq)", async () => {
    await addThroughToDone("dnsmasq_domain", { role: "source", source_host: null });
    expect(screen.queryByText("network.change.transferBySync")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "network.change.transfer" })).toBeInTheDocument();
  });

  it("still offers the transfer when the role is unknown", async () => {
    await addThroughToDone("dns_dot", { role: "unknown", source_host: null });
    expect(screen.getByRole("button", { name: "network.change.transfer" })).toBeInTheDocument();
  });

  it("does not touch the other kinds (no ha_sync, or a role that does not apply)", async () => {
    await addThroughToDone("vlan", null);
    expect(screen.getByRole("button", { name: "network.change.transfer" })).toBeInTheDocument();
  });

  // RV30 (audit finding 1): the partner of a sync source is the RECEIVER of every item that carries the kind; its preview always blocks a write, so the button is a dead end.
  it.each([
    ["kea_reservation", "network.change.transferBySync"], ["kea_subnet", "network.change.transferBySync"], ["kea_option", "network.change.transferBySync"], ["kea_peer", "network.change.transferBySync"],
    ["dhcrelay_relay", "network.change.transferBySync"], ["dhcrelay_dest", "network.change.transferBySync"],
    ["dns_forward", "network.change.transferBySync"], ["dns_host_alias", "network.change.transferBySync"],
    ["tunable", "network.change.transferBySyncSystem"], ["syslog_destination", "network.change.transferBySyncSystem"],
  ] as [NetworkKind, string][])("%s on the sync source: no transfer button, the sync note instead", async (kind, text) => {
    await addThroughToDone(kind, { role: "source", source_host: null });
    expect(screen.queryByRole("button", { name: "network.change.transfer" })).not.toBeInTheDocument();
    expect(screen.getByTestId("network-transfer-by-sync")).toHaveTextContent(text);
  });

  it.each(["dhcp_host", "dhcp_range", "dnsmasq_option", "dnsmasq_boot", "dnsmasq_tag", "dnsmasq_domain"] as NetworkKind[])(
    "%s (dnsmasq: its sync only warns) keeps the transfer on the sync source", async (kind) => {
      await addThroughToDone(kind, { role: "source", source_host: null });
      expect(screen.getByRole("button", { name: "network.change.transfer" })).toBeInTheDocument();
      expect(screen.queryByTestId("network-transfer-by-sync")).not.toBeInTheDocument();
    });

  it.each(["kea_reservation", "dhcrelay_relay", "tunable", "syslog_destination"] as NetworkKind[])("%s keeps the transfer where there is no sync or the role is unknown", async (kind) => {
    await addThroughToDone(kind, { role: "none", source_host: null });
    expect(screen.getByRole("button", { name: "network.change.transfer" })).toBeInTheDocument();
  });
});

// Live round H, F-H8b: with the automatic sync on, the dialog still offered "Transfer to <partner>" (a write on the sync target) next to the note that OPNexus synced itself.
describe("transfer to the partner when the automatic sync is on", () => {
  const hint = (auto?: Record<string, unknown>) => ({ item: "dhcrelay", receivers: ["fw-b"], ...(auto ? { auto } : {}) });
  async function done(kind: NetworkKind, haSync: unknown, onDone: () => void = () => {}, onClose: () => void = () => {}) {
    preview.current = { ha_sync: { role: "source", source_host: null } };
    preview.result = { ha_sync: haSync };
    template.current = {};
    render(
      <NetworkChangeModal hostId="h1" hostName="fw-a" kind={kind} action="add" peers={[{ id: "h2", name: "fw-b" }]} onTransfer={() => {}} onClose={onClose} onDone={onDone} />,
    );
    fireEvent.click(await screen.findByRole("button", { name: "network.change.toPreview" }));
    fireEvent.click(await screen.findByRole("button", { name: "network.change.apply" }));
    await screen.findByText("network.change.verified");
  }

  it("offers no transfer and says that the automatic sync carries the change", async () => {
    await done("dhcrelay_relay", [hint({ status: "applied", reason: null })]);
    expect(screen.queryByRole("button", { name: "network.change.transfer" })).not.toBeInTheDocument();
    expect(screen.getByTestId("network-transfer-by-auto")).toHaveTextContent("network.change.transferByAuto");
    expect(screen.queryByText("network.change.transferBySync")).not.toBeInTheDocument();
  });

  it("does the same when the automatic sync was started but did not finish (the note above keeps the button for the sync)", async () => {
    await done("dhcrelay_relay", [hint({ status: "skipped", reason: "needs_review" })]);
    expect(screen.queryByRole("button", { name: "network.change.transfer" })).not.toBeInTheDocument();
    expect(screen.getByTestId("network-transfer-by-auto")).toBeInTheDocument();
  });

  it("where the automatic sync is off (hints without `auto`) the sync note stands in for the transfer on the source (RV30: the partner is the receiver of the relay)", async () => {
    await done("dhcrelay_relay", [hint()]);
    expect(screen.queryByRole("button", { name: "network.change.transfer" })).not.toBeInTheDocument();
    expect(screen.getByTestId("network-transfer-by-sync")).toHaveTextContent("network.change.transferBySync");
    expect(screen.queryByTestId("network-transfer-by-auto")).not.toBeInTheDocument();
  });

  it("uses the text of the automatic sync, not 'sync now', for Unbound on the source when the automatic sync is on", async () => {
    await done("dns_host", [{ item: "unbound", receivers: ["fw-b"], auto: { status: "applied", reason: null } }]);
    expect(screen.getByTestId("network-transfer-by-auto")).toBeInTheDocument();
    expect(screen.queryByText("network.change.transferBySync")).not.toBeInTheDocument();
  });
});

// Live round H, F-H8c: the table behind the result dialog could show the old description for a moment after a change that was applied.
describe("the table behind the dialog is read again when the dialog is closed", () => {
  it("calls onDone when the change is applied and once more when the result dialog is closed", async () => {
    const onDone = vi.fn();
    const onClose = vi.fn();
    preview.current = {};
    template.current = {};
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_host" action="add" onClose={onClose} onDone={onDone} />);
    fireEvent.click(await screen.findByRole("button", { name: "network.change.toPreview" }));
    fireEvent.click(await screen.findByRole("button", { name: "network.change.apply" }));
    await screen.findByText("network.change.verified");
    expect(onDone).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getAllByRole("button", { name: "common.close" }).at(-1)!);      // the button at the foot of the result (the cross of the dialog has the same name)
    expect(onDone).toHaveBeenCalledTimes(2);
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("does not read it again when a dialog is closed that changed nothing", async () => {
    const onDone = vi.fn();
    const onClose = vi.fn();
    template.current = {};
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_host" action="add" onClose={onClose} onDone={onDone} />);
    await screen.findByRole("button", { name: "network.change.toPreview" });
    fireEvent.click(screen.getByRole("button", { name: "common.cancel" }));
    expect(onDone).not.toHaveBeenCalled();
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});

// 1.46 (H2): the alias form showed the first host override as if chosen while its value was empty.
describe("a choice without an empty entry", () => {
  const options = [{ value: "d1", label: "nas.lan.example" }, { value: "d2", label: "gw.lan.example" }];

  it("shows 'choose' as the selected entry while nothing is chosen, and the saved choice when there is one", async () => {
    template.current = { ...offering(["enabled", "hostname", "domain", "description"]), host: { value: "", options } as never };
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_host_alias" action="add" onClose={() => {}} onDone={() => {}} />);
    await screen.findByRole("button", { name: "network.change.toPreview" });
    const select = screen.getByRole("combobox") as HTMLSelectElement;
    expect(select.value).toBe("");
    expect(select.options[select.selectedIndex].textContent).toBe("network.change.pleaseChoose");
    expect(select.options[select.selectedIndex].disabled).toBe(true);
    expect(Array.from(select.options).map((o) => o.value)).toEqual(["", "d1", "d2"]);
    fireEvent.change(select, { target: { value: "d2" } });
    expect(select.value).toBe("d2");
    expect(screen.queryByText("network.change.pleaseChoose")).toBeNull();
  });

  it("adds no placeholder when a value is already chosen", async () => {
    template.current = { ...offering(["enabled", "hostname", "domain", "description"]), host: { value: "d1", options } as never };
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_host_alias" action="add" onClose={() => {}} onDone={() => {}} />);
    await screen.findByRole("button", { name: "network.change.toPreview" });
    const select = screen.getByRole("combobox") as HTMLSelectElement;
    expect(select.value).toBe("d1");
    expect(Array.from(select.options).map((o) => o.value)).toEqual(["d1", "d2"]);
  });
});

// F-DNS-4: the TXT text and the TTL belong to the host override form.
describe("host override form: TXT and TTL", () => {
  const offered = ["enabled", "hostname", "domain", "rr", "server", "mx", "mxprio", "txtdata", "ttl", "addptr", "description"];

  async function labelsFor(rr: string) {
    template.current = { ...offering(offered), rr: { value: rr, options: null } };
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_host" action="add" onClose={() => {}} onDone={() => {}} />);
    await screen.findByRole("button", { name: "network.change.toPreview" });
    return Array.from(document.querySelectorAll("label")).map((l) => l.textContent ?? "");
  }

  it("shows the text field for TXT and not for A, and the TTL for both", async () => {
    const txt = await labelsFor("TXT");
    expect(txt.some((l) => l.includes("network.field.txtdata"))).toBe(true);
    expect(txt.some((l) => l.includes("network.field.ttl"))).toBe(true);
    expect(txt.some((l) => l.includes("network.field.server"))).toBe(false);
    document.body.replaceChildren();
    const a = await labelsFor("A");
    expect(a.some((l) => l.includes("network.field.txtdata"))).toBe(false);
    expect(a.some((l) => l.includes("network.field.ttl"))).toBe(true);
    expect(a.some((l) => l.includes("network.field.server"))).toBe(true);
  });

  it("refuses a TTL that is not digits before the preview", async () => {
    await labelsFor("A");
    const input = screen.getByText("network.field.ttl").closest("div")!.querySelector("input")!;
    fireEvent.change(input, { target: { value: "5m" } });
    expect(screen.getByRole("alert")).toHaveTextContent("network.hint.dnsTtl");
    expect(screen.getByRole("button", { name: "network.change.toPreview" })).toBeDisabled();
    fireEvent.change(input, { target: { value: "300" } });
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });
});

// S2: with "collect options automatically" on, the three option fields the firewall resets are greyed out and not sent; the domain name is not.
describe("Kea subnet: collect options automatically", () => {
  const offered = (autocollect: string) => ({
    ...offering(["subnet", "pools"]),
    option_data_autocollect: { value: autocollect, options: null },
    "option_data.routers": { value: "192.0.2.1", options: null },
    "option_data.domain_name_servers": { value: "", options: null },
    "option_data.domain_name": { value: "", options: null },
    "option_data.ntp_servers": { value: "", options: null },
  });
  const inputOf = (label: string) => screen.getByText(label).closest("div")!.querySelector("input")!;

  it("greys the three fields out while the switch is on and sends none of them", async () => {
    template.current = offered("1");
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="kea_subnet" action="add" onClose={() => {}} onDone={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "network.change.toPreview" }));
    await screen.findByRole("button", { name: "network.change.apply" });
    expect(Object.keys(preview.sent[0].fields).filter((k) => k.startsWith("option_data."))).toEqual([]);
    expect(preview.sent[0].fields.option_data_autocollect).toBe("1");
  });

  it("sends the domain name with the switch on: the firewall keeps it (live 1.44)", async () => {
    template.current = { ...offered("1"), "option_data.domain_name": { value: "lab.example.test", options: null } };
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="kea_subnet" action="add" onClose={() => {}} onDone={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "network.change.toPreview" }));
    await screen.findByRole("button", { name: "network.change.apply" });
    expect(preview.sent[0].fields["option_data.domain_name"]).toBe("lab.example.test");
    expect(preview.sent[0].fields["option_data.routers"]).toBeUndefined();
  });

  it("the fields are disabled with the switch on and free again with it off", async () => {
    template.current = offered("1");
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="kea_subnet" action="add" onClose={() => {}} onDone={() => {}} />);
    await screen.findByRole("button", { name: "network.change.toPreview" });
    expect(inputOf("network.field.option_data.routers")).toBeDisabled();
    expect(inputOf("network.field.option_data.ntp_servers")).toBeDisabled();
    // the firewall never overwrites the domain name (KeaDhcpv4::setNodes 26.7.10, live 1.44): it stays editable
    expect(inputOf("network.field.option_data.domain_name")).not.toBeDisabled();
    expect(inputOf("network.field.subnet")).not.toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox"));
    expect(inputOf("network.field.option_data.routers")).not.toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "network.change.toPreview" }));
    await screen.findByRole("button", { name: "network.change.apply" });
    expect(preview.sent[0].fields["option_data.routers"]).toBe("192.0.2.1");
    expect(preview.sent[0].fields.option_data_autocollect).toBe("0");
  });
});


// Q7-03: what the person confirmed is the list of the risks that were on screen; the server refuses (NETWORK_ACK_STALE) when the change shows others.
describe("the risks that were shown go with the apply call", () => {
  async function toReview(kind: NetworkKind) {
    template.current = {};
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind={kind} action="add" onClose={() => {}} onDone={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "network.change.toPreview" }));
    await screen.findByRole("button", { name: "network.change.apply" });
  }

  it("sends the codes of every risk of the preview, with the acknowledgement", async () => {
    preview.current = { requires_acknowledgement: true, risks: [{ code: "dhcp_opnexus_address", params: { address: "192.0.2.1" } }, { code: "dhcp_managed_host", params: {} }] };
    await toReview("dhcp_range");
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("button", { name: "network.change.apply" }));
    await screen.findByText("network.change.verified");
    expect(preview.executed).toHaveLength(1);
    const [, , token, acknowledged, shown] = preview.executed[0];
    expect(token).toBe("n".repeat(64));
    expect(acknowledged).toBe(true);
    expect(shown).toEqual(["dhcp_opnexus_address", "dhcp_managed_host"]);
  });

  it("a change without a risk sends an empty list, not no list", async () => {
    await toReview("dns_host");
    fireEvent.click(screen.getByRole("button", { name: "network.change.apply" }));
    await screen.findByText("network.change.verified");
    expect(preview.executed[0][3]).toBe(false);
    expect(preview.executed[0][4]).toEqual([]);
  });
});

// H-3: the subnet of a Kea reservation is a UUID on the firewall; the review shows the network and keeps the UUID as a tooltip.
describe("the review names a value that is an id on the firewall", () => {
  it("shows the network of a Kea reservation's subnet with the UUID as its title", async () => {
    preview.current = { changes: [{ field: "subnet", before: null, after: "uuid-s1" }, { field: "ip_address", before: null, after: "192.0.2.50" }], labels: { subnet: { "uuid-s1": "192.0.2.0/24" } } };
    template.current = {};
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="kea_reservation" action="add" onClose={() => {}} onDone={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "network.change.toPreview" }));
    const cell = await screen.findByText("192.0.2.0/24");
    expect(cell).toHaveAttribute("title", "uuid-s1");
    expect(screen.queryByText("uuid-s1")).toBeNull();
    expect(screen.getByText("192.0.2.50")).not.toHaveAttribute("title");
  });
});

// P2-12: the live check after a host override is extra information under the result; it never replaces the verdict of the check.
describe("the live check line of the result", () => {
  async function applied(live: unknown) {
    preview.result = live === undefined ? {} : { live_check: live };
    template.current = {};
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_host" action="add" onClose={() => {}} onDone={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "network.change.toPreview" }));
    fireEvent.click(await screen.findByRole("button", { name: "network.change.apply" }));
    await screen.findByText("network.change.verified");
  }
  const check = (match: boolean | null) => ({ name: "host-a.example.test", record_type: "A", expected: "192.0.2.10", answered: match === false ? ["192.0.2.99"] : [], match });

  it.each([[true, "works"], [false, "differs"], [null, "unchecked"]])("match %s shows the text %s next to the unchanged verdict", async (match, key) => {
    await applied(check(match));
    expect(screen.getByTestId("network-live-check")).toHaveTextContent(`network.change.liveCheck.${key}.badge`);
    expect(screen.getByTestId("network-live-check")).toHaveTextContent(`network.change.liveCheck.${key}.text`);
    expect(screen.getByText("network.change.verified")).toBeInTheDocument();
  });

  it("shows no line for a change without a live check", async () => {
    await applied(null);
    expect(screen.queryByTestId("network-live-check")).not.toBeInTheDocument();
  });
});

// P2-14: the tags and own options of the DHCP kinds are lists of ids the firewall names; the dialog offers one box each and sends the comma list.
describe("a field that holds several ids (P2-14)", () => {
  const withChoices = (options: { value: string; label: string }[]) => {
    template.current = { ...offering(["interface", "tag", "set_tag", "type", "option", "value"]), tag: { value: "", options } } as unknown as typeof template.current;
  };

  it("offers one box per choice, labels the DHCP tag as a DHCP tag (not a VLAN tag) and sends the comma list", async () => {
    withChoices([{ value: "", label: "" }, { value: "t-1", label: "pxe" }, { value: "t-2", label: "voip" }]);
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dnsmasq_option" action="add" onClose={() => {}} onDone={() => {}} />);
    await screen.findByRole("button", { name: "network.change.toPreview" });
    expect(screen.getByText("network.field.dhcpTag")).toBeInTheDocument();
    const boxes = screen.getByTestId("multiselect-tag").querySelectorAll("input[type=checkbox]");
    expect(boxes).toHaveLength(2);              // the empty choice is not offered
    fireEvent.click(boxes[0]);
    fireEvent.click(boxes[1]);
    fireEvent.click(boxes[0]);
    fireEvent.click(boxes[0]);
    fireEvent.click(screen.getByRole("button", { name: "network.change.toPreview" }));
    await screen.findByRole("button", { name: "network.change.apply" });
    expect(preview.sent[0].fields.tag).toBe("t-2,t-1");
  });

  it("says so when the firewall has nothing to choose from", async () => {
    withChoices([]);
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dnsmasq_option" action="add" onClose={() => {}} onDone={() => {}} />);
    await screen.findByRole("button", { name: "network.change.toPreview" });
    expect(within(screen.getByTestId("multiselect-tag")).getByText("network.change.noChoices")).toBeInTheDocument();
  });

  // LBC-3: a firewall without own Kea options / dnsmasq tags answers an empty list; the dialog must not send "[]" (the firewall refuses it)
  it.each([["kea_subnet", "option"], ["kea_reservation", "option"], ["dnsmasq_option", "tag"], ["dnsmasq_boot", "tag"]] as [NetworkKind, string][])(
    "%s: an empty list from the firewall (even the text \"[]\") is never sent when the object is created", async (kind, field) => {
      template.current = { ...offering(["subnet", "description", "filename"]), [field]: { value: "[]", options: [] } } as unknown as typeof template.current;
      render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind={kind} action="add" preset={{ description: "t", filename: "x.pxe" }} onClose={() => {}} onDone={() => {}} />);
      await screen.findByRole("button", { name: "network.change.toPreview" });
      expect(within(screen.getByTestId(`multiselect-${field}`)).getByText("network.change.noChoices")).toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "network.change.toPreview" }));
      await screen.findByRole("button", { name: "network.change.apply" });
      expect(preview.sent[0].fields).not.toHaveProperty(field);
      expect(Object.values(preview.sent[0].fields)).not.toContain("[]");
      fireEvent.click(screen.getByRole("button", { name: "network.change.apply" }));
      await screen.findByText("network.change.verified");
      const sentToExecute = (preview.executed[0][1] as { fields: Record<string, string> }).fields;
      expect(sentToExecute).not.toHaveProperty(field);
    });

  it.each([["dnsmasq_option", "set_tag"], ["kea_reservation", "subnet"]] as [NetworkKind, string][])(
    "%s: a single choice field that arrives as the text \"[]\" without any choice is sent as nothing", async (kind, field) => {
      template.current = { ...offering(["description", "hw_address"]), [field]: { value: "[]", options: [] } } as unknown as typeof template.current;
      render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind={kind} action="add" preset={{ description: "t" }} onClose={() => {}} onDone={() => {}} />);
      await screen.findByRole("button", { name: "network.change.toPreview" });
      fireEvent.click(screen.getByRole("button", { name: "network.change.toPreview" }));
      await screen.findByRole("button", { name: "network.change.apply" });
      expect(preview.sent[0].fields).not.toHaveProperty(field);
      expect(Object.values(preview.sent[0].fields)).not.toContain("[]");
    });

  it("does not send a list without choices on an add even when a value was preset", async () => {
    template.current = { ...offering(["subnet", "description"]), option: { value: "", options: [] } } as unknown as typeof template.current;
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="kea_subnet" action="add" preset={{ description: "t", option: "gone-1" }} onClose={() => {}} onDone={() => {}} />);
    await screen.findByRole("button", { name: "network.change.toPreview" });
    fireEvent.click(screen.getByRole("button", { name: "network.change.toPreview" }));
    await screen.findByRole("button", { name: "network.change.apply" });
    expect(preview.sent[0].fields).not.toHaveProperty("option");
    expect(preview.sent[0].fields.description).toBe("t");
  });

  it("an edit does not send the list again when the firewall holds none (the text \"[]\" counts as empty)", async () => {
    template.current = { ...offering(["subnet", "description"]), option: { value: "", options: [] } } as unknown as typeof template.current;
    item.current = { subnet: "198.18.0.0/24", description: "old", option: "[]" };
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="kea_subnet" action="set" uuid="u1" onClose={() => {}} onDone={() => {}} />);
    await screen.findByRole("button", { name: "network.change.toPreview" });
    fireEvent.change(screen.getByDisplayValue("old"), { target: { value: "new" } });
    fireEvent.click(screen.getByRole("button", { name: "network.change.toPreview" }));
    await screen.findByRole("button", { name: "network.change.apply" });
    expect(preview.sent[0].fields).toEqual({ description: "new" });
  });

  it("keeps the label of a VLAN tag for the VLAN", async () => {
    template.current = offering(["if", "tag", "pcp", "descr"]);
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="vlan" action="add" onClose={() => {}} onDone={() => {}} />);
    await screen.findByRole("button", { name: "network.change.toPreview" });
    expect(screen.getByText("network.field.tag")).toBeInTheDocument();
    expect(screen.queryByText("network.field.dhcpTag")).toBeNull();
  });
});


// P2-15: the Kea settings are ONE object per firewall: the dialog edits it without a uuid, loads what it holds under the fixed name "settings"
// and offers exactly the four settings.
describe("the Kea settings (an object without a uuid)", () => {
  it("loads the current values without being given a uuid, offers the four settings and sends the change without a uuid", async () => {
    template.current = {
      "general.enabled": { value: "1", options: null }, "general.interfaces": { value: "lan", options: null }, "general.valid_lifetime": { value: "4000", options: null },
      "general.fwrules": { value: "1", options: null }, "general.manual_config": { value: "0", options: null }, "ha.enabled": { value: "0", options: null },
    };
    item.current = { "general.enabled": "1", "general.interfaces": "lan", "general.valid_lifetime": "4000", "general.fwrules": "1", "ha.enabled": "0" };
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="kea_settings" action="set" onClose={() => {}} onDone={() => {}} />);
    await screen.findByRole("button", { name: "network.change.toPreview" });
    expect(item.asked).toEqual([["h1", "kea_settings", "settings"]]);
    const labels = Array.from(document.querySelectorAll("label")).map((l) => l.textContent ?? "").filter((t) => t.startsWith("network.field."));
    expect(labels).toEqual(["network.field.general.enabled", "network.field.general.enabledHint", "network.field.general.interfaces", "network.field.general.valid_lifetime",
      "network.field.general.fwrules", "network.field.general.fwrulesHint", "network.field.ha.enabled", "network.field.ha.enabledHint"]);
    fireEvent.change(screen.getByDisplayValue("4000"), { target: { value: "7200" } });
    fireEvent.click(screen.getByRole("button", { name: "network.change.toPreview" }));
    await screen.findByRole("button", { name: "network.change.apply" });
    expect(preview.sent).toHaveLength(1);
    expect(preview.sent[0]).toMatchObject({ kind: "kea_settings", action: "set", fields: { "general.valid_lifetime": "7200" } });
    expect(JSON.parse(JSON.stringify(preview.sent[0]))).not.toHaveProperty("uuid");      // what goes over the wire has none (undefined is dropped)
    expect(Object.keys(preview.sent[0].fields)).toEqual(["general.valid_lifetime"]);
  });

  it("does not ask for an object that another kind would need a uuid for", async () => {
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_host" action="set" onClose={() => {}} onDone={() => {}} />);
    await screen.findByRole("button", { name: "network.change.toPreview" });
    expect(item.asked).toEqual([]);
  });
});

// P2-18: a blocklist policy. The download runs on the firewall after the apply (status applied_loading); the live check is the blocklist test.
describe("the result of a blocklist policy", () => {
  async function appliedPolicy(result: Record<string, unknown>) {
    preview.result = result;
    template.current = {};
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_dnsbl" action="add" onClose={() => {}} onDone={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "network.change.toPreview" }));
    fireEvent.click(await screen.findByRole("button", { name: "network.change.apply" }));
    await screen.findByText(result.status === "applied_loading" ? "network.change.appliedLoading" : "network.change.verified");
  }
  const blocklist = (match: boolean | null) => ({ name: "ads.example.test", record_type: "BLOCKLIST", expected: "Block", answered: match === null ? [] : [match ? "Block" : "Pass"], match, check: "blocklist" });

  it("says that the lists are still loading and keeps the verdict of the read-back", async () => {
    await appliedPolicy({ status: "applied_loading" });
    expect(screen.getByTestId("network-loading-note")).toHaveTextContent("network.change.loadingNote");
    expect(screen.getByText("network.change.appliedLoading")).toBeInTheDocument();
    expect(screen.queryByText("network.change.verified")).toBeNull();      // "Applied and checked" next to "the lists are still loading" would contradict itself
  });

  it("shows no loading note for any other result", async () => {
    await appliedPolicy({});
    expect(screen.queryByTestId("network-loading-note")).not.toBeInTheDocument();
  });

  it.each([[true, "works"], [false, "differs"], [null, "unchecked"]])("shows the blocklist texts for match %s (%s), not the lookup texts", async (match, key) => {
    await appliedPolicy({ status: "applied_loading", live_check: blocklist(match) });
    const line = screen.getByTestId("network-live-check");
    expect(line).toHaveTextContent(`network.change.blocklistCheck.${key}.badge`);
    expect(line).toHaveTextContent(`network.change.blocklistCheck.${key}.text`);
    expect(line).not.toHaveTextContent("network.change.liveCheck.");
  });

  it("offers the blocklist form with the fields of the table and no field the table does not know", async () => {
    template.current = offering(["enabled", "description", "type", "lists", "allowlists", "blocklists", "wildcards", "source_nets", "address", "nxdomain", "cache_ttl", "unknown_extra"]);
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_dnsbl" action="add" onClose={() => {}} onDone={() => {}} />);
    await screen.findByRole("button", { name: "network.change.toPreview" });
    const labels = Array.from(document.querySelectorAll("label")).map((l) => l.textContent ?? "");
    for (const name of ["lists", "allowlists", "blocklists", "wildcards", "source_nets", "cache_ttl"]) expect(labels.some((l) => l.includes(`network.field.${name}`))).toBe(true);
    expect(labels.some((l) => l.includes("unknown_extra"))).toBe(false);
  });
});

// 1.47 B-5: what the result of a tunable change says (runtime: the API was checked; boot: nothing can be checked).
describe("result of a tunable change", () => {
  async function done(result: Record<string, unknown>) {
    preview.result = result;
    template.current = {};
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="tunable" action="add" onClose={() => {}} onDone={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "network.change.toPreview" }));
    fireEvent.click(await screen.findByRole("button", { name: "network.change.apply" }));
    await screen.findByText("network.change.verified");
  }

  it("names the checked API for a runtime tunable", async () => {
    await done({ health: "ok", reboot_needed: false });
    expect(screen.getByTestId("network-health-ok")).toHaveTextContent("network.change.healthOk");
    expect(screen.queryByTestId("network-reboot-needed")).not.toBeInTheDocument();
  });

  it("names the reboot for a boot tunable and claims no check", async () => {
    await done({ health: null, reboot_needed: true });
    expect(screen.getByTestId("network-reboot-needed")).toHaveTextContent("network.change.rebootNeeded");
    expect(screen.queryByTestId("network-health-ok")).not.toBeInTheDocument();
  });

  it("says nothing extra for a kind without either", async () => {
    await done({});
    expect(screen.queryByTestId("network-health-ok")).not.toBeInTheDocument();
    expect(screen.queryByTestId("network-reboot-needed")).not.toBeInTheDocument();
  });
});

// RV6 (V1 U3): the delete dialog is not empty while its preview loads: the name of the object is there at once.
describe("the delete dialog before its preview has arrived", () => {
  it("names the object and says it is loading", async () => {
    template.current = offering(["tunable", "value"]);
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="tunable" action="del" uuid="u1" subject="net.inet.icmp.icmplim" onClose={() => {}} onDone={() => {}} />);
    const loading = screen.getByTestId("network-review-loading");
    expect(loading).toHaveTextContent("net.inet.icmp.icmplim");
    expect(loading).toHaveTextContent("common.loading");
    expect(await screen.findByRole("button", { name: "network.change.apply" })).toBeInTheDocument();
    expect(screen.queryByTestId("network-review-loading")).toBeNull();
  });
});

// RV38: the preview names a select value the way the form does ("WAN", "IP Alias"), not as the raw value the firewall stores.
describe("the preview of a virtual IP shows the words of the form", () => {
  it("interface and mode are the labels of the choices, the raw value is the tooltip; a value that is no choice stays as it is", async () => {
    template.current = {
      interface: { value: "wan", options: [{ value: "wan", label: "WAN", selected: true }, { value: "lan", label: "LAN", selected: false }] },
      mode: { value: "ipalias", options: [{ value: "ipalias", label: "IP Alias", selected: true }, { value: "carp", label: "CARP", selected: false }] },
      network: { value: "", options: null },
    } as unknown as typeof template.current;
    preview.current = { changes: [
      { field: "interface", before: null, after: "wan" }, { field: "mode", before: "carp", after: "ipalias" }, { field: "network", before: null, after: "192.0.2.5" }, { field: "descr", before: null, after: "other" },
    ] };
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="vip" action="add" onClose={() => {}} onDone={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "network.change.toPreview" }));
    const wan = await screen.findByText("WAN", { selector: "td" });
    expect(wan).toHaveAttribute("title", "wan");
    expect(screen.getByText("IP Alias", { selector: "td" })).toHaveAttribute("title", "ipalias");
    expect(screen.getByText("CARP", { selector: "td" })).toHaveAttribute("title", "carp");
    expect(screen.getByText("192.0.2.5")).not.toHaveAttribute("title");
    expect(screen.getByText("other")).toBeInTheDocument();
  });
});
