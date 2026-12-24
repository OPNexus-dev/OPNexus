import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import type { CoreInterface, CoreProbe, DnsCoreUsage as Usage } from "@/lib/dnsCore";
import en from "@/lib/i18n/en.json";
import de from "@/lib/i18n/de.json";
import { translate, translateCount } from "@/lib/i18n";

const getDnsCoreUsage = vi.fn();
const probeDnsCore = vi.fn();
let permissions: string[] = ["hosts.read", "hosts.prepare"];
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: {
    getDnsCoreUsage: (...a: unknown[]) => getDnsCoreUsage(...a),
    probeDnsCore: (...a: unknown[]) => probeDnsCore(...a),
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions, read_only: false }),
  },
}));
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({
    language: "en", locale: "en-GB", setLanguage: () => {},
    t: (key: string, params?: Record<string, string | number>) => (params ? `${key} ${Object.values(params).join("|")}` : key),
    tn: (key: string, n: number, params?: Record<string, string | number>) => `${key} ${[n, ...Object.values(params ?? {})].join("|")}`,
    ts: (s: string) => s,
    errorMessage: (e: unknown, fallback = "common.requestFailed") => (e instanceof Error && e.message.startsWith("code:") ? e.message : fallback),
  }),
}));

import { DnsCoreUsage } from "@/components/network/DnsCoreUsage";
import { forgetPermissions } from "@/lib/usePermissions";

const row = (over: Partial<CoreInterface> = {}): CoreInterface => ({
  identifier: "lan", label: "LAN", addresses: [{ address: "192.0.2.1", kind: "static", vhid: null }],
  answers: [{ service: "unbound", port: 53 }], other_ports: [], dhcp_excluded: false, told_but_unserved: false,
  gives: [{ source: "kea", family: "v4", target: "firewall", automatic: true, servers: ["192.0.2.1"], active: true, detail: "" }],
  ...over,
});
const usage = (over: Partial<Usage> = {}): Usage => ({
  host_id: "h1", host_name: "fw", generated_at: new Date().toISOString(), inventory_at: new Date().toISOString(),
  unbound: { enabled: true, port: 53, interfaces: [], outgoing_interfaces: [] },
  dnsmasq: { enabled: false, port: null, dns_port: 53, interfaces: [], no_dhcp_interfaces: [] },
  interfaces: [row()], loopback_answers: [{ service: "unbound", port: 53 }], loopback_forwards: [], others: [], others_unread: 0,
  firewall_self: { source: "backup", backup_at: new Date().toISOString(), local_resolver_first: true, system_servers: ["192.0.2.53"], hostname: "fw", domain: "example.test" },
  opnexus: { by_name: false, name: "", name_is_local: null, source_address: "192.0.2.50", source_network_interface: "lan", source_network_told_firewall: true },
  counts: { interfaces: 1, told_firewall: 1, answering: 1, told_but_unserved: 0, other_firewalls: 0 },
  unread: [], not_seen: ["clients_routed", "clients_fixed", "vpn_push", "firewalls_unmanaged", "isc6_kea6", "vip_nobind", "opnexus_resolver", "service_state"],
  ...over,
});
const probe = (over: Partial<CoreProbe> = {}): CoreProbe => ({
  host_id: "h1", host_name: "fw", name: "fw.example.test", name_source: "own", performed_at: new Date().toISOString(), reason: null,
  targets: [
    { address: "127.0.0.1", label: "", result: "answered", has_record: true, milliseconds: 3, message: "" },
    { address: "192.0.2.1", label: "LAN", result: "no_answer", has_record: null, milliseconds: null, message: "timeout" },
  ],
  ...over,
});

beforeEach(() => {
  setViewport(1440);
  permissions = ["hosts.read", "hosts.prepare"];
  forgetPermissions();
  getDnsCoreUsage.mockReset();
  probeDnsCore.mockReset();
});

const renderIt = () => render(<DnsCoreUsage hostId="h1" />);

describe("DnsCoreUsage: before the calculation", () => {
  it("reads nothing on its own, shows the hint and has the limits one click away (folded, not gone)", () => {
    renderIt();
    expect(getDnsCoreUsage).not.toHaveBeenCalled();
    expect(screen.getByTestId("dnscore-hint")).toBeInTheDocument();
    const limits = screen.getByTestId("dnscore-limits");
    expect(limits.tagName).toBe("DETAILS");
    expect(limits).not.toHaveAttribute("open");
    expect(within(limits).getByText("network.dnsCore.limits.lead")).toBeInTheDocument();
    for (const code of ["clients_routed", "vpn_push", "firewalls_unmanaged", "service_state"]) {
      expect(within(limits).getByText(`network.dnsCore.notSeen.${code}`)).toBeInTheDocument();
    }
  });
});

describe("DnsCoreUsage: the calculation", () => {
  it("asks once per press and shows the summary without an alarm when all is served", async () => {
    getDnsCoreUsage.mockResolvedValue(usage());
    renderIt();
    fireEvent.click(screen.getByTestId("dnscore-calc"));
    expect(await screen.findByTestId("dnscore-summary")).toHaveTextContent("network.dnsCore.summary 1|1");
    expect(getDnsCoreUsage).toHaveBeenCalledWith("h1", false);
    expect(screen.queryByTestId("dnscore-unserved-summary")).toBeNull();
    expect(screen.queryByTestId("dnscore-unserved")).toBeNull();
    expect(screen.getByTestId("dnscore-limits")).toBeInTheDocument();
  });

  it("a second press asks for a fresh calculation", async () => {
    getDnsCoreUsage.mockResolvedValue(usage());
    renderIt();
    fireEvent.click(screen.getByTestId("dnscore-calc"));
    await screen.findByTestId("dnscore-result");
    fireEvent.click(screen.getByTestId("dnscore-calc"));
    await waitFor(() => expect(getDnsCoreUsage).toHaveBeenLastCalledWith("h1", true));
  });

  it("after a change on the page the next calculation is fresh, even though the result was cleared", async () => {
    getDnsCoreUsage.mockResolvedValue(usage());
    const view = render(<DnsCoreUsage hostId="h1" reloadKey={0} />);
    fireEvent.click(screen.getByTestId("dnscore-calc"));
    await screen.findByTestId("dnscore-result");
    expect(getDnsCoreUsage).toHaveBeenLastCalledWith("h1", false);
    view.rerender(<DnsCoreUsage hostId="h1" reloadKey={1} />);
    await waitFor(() => expect(screen.queryByTestId("dnscore-result")).toBeNull());
    fireEvent.click(screen.getByTestId("dnscore-calc"));
    await waitFor(() => expect(getDnsCoreUsage).toHaveBeenLastCalledWith("h1", true));
  });

  it("marks a network that is told to use the firewall but where nothing answers", async () => {
    getDnsCoreUsage.mockResolvedValue(usage({
      interfaces: [row({ answers: [], told_but_unserved: true })],
      counts: { interfaces: 1, told_firewall: 1, answering: 0, told_but_unserved: 1, other_firewalls: 0 },
    }));
    renderIt();
    fireEvent.click(screen.getByTestId("dnscore-calc"));
    expect(await screen.findByTestId("dnscore-unserved-summary")).toHaveTextContent("network.dnsCore.unservedSummary 1");
    expect(screen.getAllByTestId("dnscore-unserved").length).toBeGreaterThan(0);
  });

  it("lists other firewalls, what could not be read and the way OPNexus comes in", async () => {
    getDnsCoreUsage.mockResolvedValue(usage({
      others: [{ host_id: "h2", host_name: "fw-2", partner: true, via: "forward", domain: "", address: "192.0.2.1", port: 53, answered: true, as_of: null }],
      others_unread: 2, unread: ["dhcp_ranges", "isc"],
      opnexus: { by_name: true, name: "fw.example.test", name_is_local: true, source_address: null, source_network_interface: null, source_network_told_firewall: null },
    }));
    renderIt();
    fireEvent.click(screen.getByTestId("dnscore-calc"));
    expect(await screen.findByTestId("dnscore-other")).toHaveTextContent("fw-2");
    expect(screen.getByTestId("dnscore-others-unread")).toHaveTextContent("network.dnsCore.others.unread 2");
    expect(within(screen.getByTestId("dnscore-unread")).getByText("network.dnsCore.unread.isc")).toBeInTheDocument();
    expect(screen.getByTestId("dnscore-opnexus")).toHaveTextContent("network.dnsCore.opnexus.nameLocal");
  });

  it("shows a readable error and keeps the limits when the firewall cannot be reached", async () => {
    getDnsCoreUsage.mockRejectedValue(new Error("code:UPSTREAM"));
    renderIt();
    fireEvent.click(screen.getByTestId("dnscore-calc"));
    expect(await screen.findByTestId("dnscore-error")).toHaveTextContent("code:UPSTREAM");
    expect(screen.queryByTestId("dnscore-result")).toBeNull();
    expect(screen.getByTestId("dnscore-limits")).toBeInTheDocument();
  });

  it("is usable at 375 px", async () => {
    setViewport(375, { coarse: true });
    getDnsCoreUsage.mockResolvedValue(usage({ interfaces: [row({ told_but_unserved: true, answers: [] })] }));
    renderIt();
    fireEvent.click(screen.getByTestId("dnscore-calc"));
    expect(await screen.findByTestId("dnscore-result")).toBeInTheDocument();
    expect(screen.getByTestId("dnscore-limits")).toBeInTheDocument();
    expect(screen.getAllByText("LAN").length).toBeGreaterThan(0);
  });
});

describe("DnsCoreUsage: the test that the firewall answers", () => {
  it("is offered only to an account that may prepare", async () => {
    permissions = ["hosts.read"];
    forgetPermissions();
    renderIt();
    await waitFor(() => expect(screen.getByTestId("dnscore-calc")).toBeInTheDocument());
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.queryByTestId("dnscore-probe")).toBeNull();
  });

  it("shows who answered and who did not", async () => {
    probeDnsCore.mockResolvedValue(probe());
    renderIt();
    fireEvent.click(await screen.findByTestId("dnscore-probe"));
    expect(await screen.findByTestId("dnscore-probe-name")).toHaveTextContent("fw.example.test");
    expect(screen.getByTestId("dnscore-probe-summary")).toHaveTextContent("network.dnsCore.probe.summary 2|1");
    const rows = screen.getAllByTestId("dnscore-probe-target");
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent("network.dnsCore.probe.result.answered");
    expect(rows[1]).toHaveTextContent("network.dnsCore.probe.result.no_answer");
    expect(probeDnsCore).toHaveBeenCalledWith("h1");
  });

  it("says that nothing was asked when the firewall has no own name", async () => {
    probeDnsCore.mockResolvedValue(probe({ name: "", name_source: "none", targets: [], reason: "no_name" }));
    renderIt();
    fireEvent.click(await screen.findByTestId("dnscore-probe"));
    expect(await screen.findByTestId("dnscore-probe-noname")).toBeInTheDocument();
    expect(screen.queryByTestId("dnscore-probe-target")).toBeNull();
  });

  it("shows the missing privilege of the firewall", async () => {
    probeDnsCore.mockResolvedValue(probe({ targets: [], reason: "forbidden" }));
    renderIt();
    fireEvent.click(await screen.findByTestId("dnscore-probe"));
    expect(await screen.findByTestId("dnscore-probe-forbidden")).toBeInTheDocument();
  });

  it("shows the wait message when the test is pressed too often", async () => {
    probeDnsCore.mockRejectedValue(new Error("code:DNS_DIAGNOSTICS_THROTTLED"));
    renderIt();
    fireEvent.click(await screen.findByTestId("dnscore-probe"));
    expect(await screen.findByTestId("dnscore-probe-error")).toHaveTextContent("code:DNS_DIAGNOSTICS_THROTTLED");
  });
});

// Catalogs: every text the card can ask for exists in both languages; counts read as proper plurals.
describe("catalog network.dnsCore", () => {
  const sources = ["dnsmasq", "dnsmasq6", "kea", "kea6", "isc", "radvd"];
  const targets = ["firewall", "other", "system", "none", "unknown"];
  const keys = [
    ...sources.map((s) => `source.${s}`), ...targets.map((x) => `target.${x}`),
    ...["clients_routed", "clients_fixed", "vpn_push", "firewalls_unmanaged", "isc6_kea6", "vip_nobind", "opnexus_resolver", "service_state"].map((c) => `notSeen.${c}`),
    ...["dns", "dns_settings", "dns_dnsmasq", "dnsmasq_options", "dnsmasq_domains", "own_address", "dhcp_services", "isc", "others", "ra", "kea6", "kea_subnets", "dhcp_ranges", "vips", "dns_forwards"].map((c) => `unread.${c}`),
    ...["unbound", "dnsmasq"].map((s) => `service.${s}`),
    ...["forward", "dot", "system"].map((v) => `others.via.${v}`),
    ...["unbound", "dnsmasq", "nobody"].map((v) => `forwards.servedBy.${v}`),
    ...["answered", "no_answer", "not_checked"].map((v) => `probe.result.${v}`),
    ...["no_name", "forbidden", "unreadable"].map((v) => `probe.reason.${v}`),
    "limits.lead", "probe.note", "probe.button",
  ];
  for (const lang of ["en", "de"] as const) {
    it(`has every key in ${lang}`, () => {
      for (const key of keys) expect(translate(lang, `network.dnsCore.${key}`), key).not.toBe(`network.dnsCore.${key}`);
    });
  }
  it("has no number in brackets as a fake plural", () => {
    for (const dict of [en, de]) expect(JSON.stringify(dict.network.dnsCore)).not.toMatch(/\(n\)|\(en\)|\(s\)/);
  });
  it("reads as singular and plural in English", () => {
    expect(translateCount("en", "network.dnsCore.unservedSummary", 1)).not.toBe(translateCount("en", "network.dnsCore.unservedSummary", 2));
    expect(translateCount("en", "network.dnsCore.summary", 1, { told: 1 })).not.toMatch(/1 networks/);
    expect(translateCount("en", "network.dnsCore.summary", 3, { told: 2 })).toMatch(/3 networks/);
  });
  it("reads as singular and plural in German", () => {
    expect(translateCount("de", "network.dnsCore.others.unread", 1)).not.toBe(translateCount("de", "network.dnsCore.others.unread", 2));
  });
});
