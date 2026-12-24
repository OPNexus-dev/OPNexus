import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import DhcpMigrationPage from "@/app/network/dhcp/migration/page";
import { DhcpMigrationCard } from "@/components/network/DhcpMigrationCard";
import type { HostNetwork } from "@/lib/api";
import type { MigrationAnswer, MigrationItem, MigrationReport } from "@/lib/dhcpMigration";

const listHosts = vi.fn();
const getDhcpMigration = vi.fn();
const getMigrationIscState = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: { listHosts: (...a: unknown[]) => listHosts(...a), getDhcpMigration: (...a: unknown[]) => getDhcpMigration(...a), getMigrationIscState: (...a: unknown[]) => getMigrationIscState(...a) },
}));
vi.mock("next/navigation", () => ({ useSearchParams: () => new URLSearchParams("host=h2") }));
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({
    language: "en", locale: "en-GB", setLanguage: () => {},
    t: (key: string, params?: Record<string, string | number>) => (params ? `${key} ${Object.values(params).join("|")}` : key),
    ts: (s: string) => s,
    errorMessage: (_e: unknown, fallback = "common.requestFailed") => fallback,
  }),
}));

const item = (over: Partial<MigrationItem>): MigrationItem => ({
  id: "x", interface: "lan", category: "option", source: "gateway", verdict: "direct", reason: "", hints: [], params: {}, targets: [], depends_on: [], subject: null, ...over,
});
const stats = { total: 2, in_pool: 1, without_ip: 1, with_own_options: 0, with_client_id: 0, mac_on_other_interface: 0 };
const report = (over: Partial<MigrationReport> = {}): MigrationReport => ({
  target: "kea",
  interfaces: [{
    key: "lan", label: "LAN", enabled: true, network: "192.0.2.0/24", address: "192.0.2.1", vips: [], no_dhcp: "", counts: { direct: 1, manual: 1, adapted: 1 }, staticmaps: stats,
    items: [
      item({ id: "lan/network/subnet", category: "network", source: "subnet" }),
      item({ id: "lan/lease_time/maxleasetime", category: "lease_time", source: "maxleasetime", verdict: "manual", reason: "kea_no_max_lifetime" }),
      item({ id: "lan/staticmap/staticmap/1", category: "staticmap", source: "staticmap", verdict: "adapted", reason: "reservation_without_ip", params: { n: 1 },
             subject: { mac: "00:00:5e:00:53:01", client_id: "", address: "", hostname: "host-a" } }),
    ],
  }, {
    key: "opt1", label: "", enabled: false, network: "", address: "", vips: [], no_dhcp: "", counts: { not_needed: 1 }, staticmaps: { ...stats, total: 0 },
    items: [item({ id: "opt1/interface/interface", interface: "opt1", category: "interface", source: "interface", verdict: "not_needed", reason: "interface_disabled" })],
  }],
  summary: { direct: 1, adapted: 1, manual: 1, conflict: 0, not_needed: 1 }, categories: {}, reasons: { kea_no_max_lifetime: 1, reservation_without_ip: 1 },
  todo: [], todo_total: 0,
  stats: { interfaces: 2, interfaces_no_dhcp: 0, enabled_interfaces: 1, interfaces_without_ipv4: 0, ranges: 1, pools: 0, staticmaps: 2, staticmaps_skipped: 0, staticmaps_in_pool: 1, staticmaps_without_ip: 1,
           staticmaps_with_own_options: 0, staticmaps_with_client_id: 0, macs_on_several_interfaces: 0, failover_interfaces: 0, ddns_interfaces: 0 },
  notes: ["isc_eol", "conflicts_not_checked"], details_hidden: false, values_hidden: false, ...over,
});
const answer = (r: MigrationReport | null, status: MigrationAnswer["isc_status"] = "ok", target: "kea" | "dnsmasq" = "kea"): MigrationAnswer => ({ host_id: "h2", target, isc_status: status, report: r });

beforeEach(() => {
  listHosts.mockReset();
  listHosts.mockResolvedValue([{ id: "h1", name: "fw-a" }, { id: "h2", name: "fw-b" }]);
  getDhcpMigration.mockReset();
  getDhcpMigration.mockResolvedValue(answer(report()));
});

describe("the move report page", () => {
  it("asks for the firewall of the link and shows the verdicts, the notes and the checklist", async () => {
    render(<DhcpMigrationPage />);
    expect(await screen.findByTestId("migration-report")).toBeInTheDocument();
    expect(getDhcpMigration).toHaveBeenCalledWith("h2", "kea");
    const summary = screen.getByTestId("migration-summary");
    expect(summary).toHaveTextContent("1 dhcp.migration.verdict.direct");
    expect(summary).toHaveTextContent("dhcp.migration.settled 50");
    expect(screen.getByTestId("migration-note-isc_eol")).toHaveTextContent("dhcp.migration.note.isc_eol");
    expect(screen.getByTestId("migration-note-conflicts_not_checked")).toBeInTheDocument();
    const steps = within(screen.getByTestId("migration-checklist")).getAllByRole("listitem");
    expect(steps).toHaveLength(8);
    // a single firewall: no pair, no high availability to promise
    expect(steps.map((li) => li.getAttribute("data-testid"))).toEqual(
      ["backup_single", "create_single_kea", "lease_time", "isc_off", "service_on_kea", "check_single", "way_back", "remove_isc"].map((k) => `migration-step-${k}`));
    expect(within(screen.getByTestId("migration-reasons")).getByText(/dhcp.migration.reason.kea_no_max_lifetime/)).toBeInTheDocument();
  });

  it("lists only what needs attention by default and everything on request", async () => {
    render(<DhcpMigrationPage />);
    const lan = await screen.findByTestId("migration-if-lan");
    expect(within(lan).getByText("maxleasetime")).toBeInTheDocument();
    expect(within(lan).queryByText("subnet")).toBeNull();
    fireEvent.click(screen.getByLabelText("dhcp.migration.onlyAttention"));
    expect(within(screen.getByTestId("migration-if-lan")).getAllByText("subnet").length).toBeGreaterThan(0);
  });

  it("shows the static assignments with MAC address and name only when the answer carries them", async () => {
    render(<DhcpMigrationPage />);
    expect(await screen.findByTestId("migration-subject")).toHaveTextContent("00:00:5e:00:53:01 host-a");
    expect(screen.queryByTestId("migration-details-hidden")).toBeNull();
  });

  it("without the details it says so and shows numbers only", async () => {
    const hidden = report({ details_hidden: true });
    hidden.interfaces[0].items = hidden.interfaces[0].items.filter((i) => i.category !== "staticmap");
    getDhcpMigration.mockResolvedValue(answer(hidden));
    render(<DhcpMigrationPage />);
    expect(await screen.findByTestId("migration-details-hidden")).toBeInTheDocument();
    expect(screen.queryByTestId("migration-subject")).toBeNull();
    expect(screen.getByTestId("migration-static-lan")).toHaveTextContent("dhcp.migration.staticStats 2|1|1|0|0|0");
    expect(document.body.textContent).not.toContain("00:00:5e");
  });

  it("switching the target asks again for dnsmasq and shows the hint", async () => {
    render(<DhcpMigrationPage />);
    await screen.findByTestId("migration-report");
    expect(screen.queryByTestId("migration-dnsmasq-hint")).toBeNull();
    getDhcpMigration.mockResolvedValue(answer(report({ target: "dnsmasq" }), "ok", "dnsmasq"));
    fireEvent.click(screen.getByLabelText("dhcp.migration.target.dnsmasq"));
    await waitFor(() => expect(getDhcpMigration).toHaveBeenLastCalledWith("h2", "dnsmasq"));
    expect(await screen.findByTestId("migration-dnsmasq-hint")).toBeInTheDocument();
  });

  it.each([["none"], ["throttled"], ["unavailable"]] as const)("says what is wrong when the status is %s and shows no report", async (status) => {
    getDhcpMigration.mockResolvedValue(answer(null, status));
    render(<DhcpMigrationPage />);
    expect(await screen.findByTestId("migration-status")).toHaveTextContent(`dhcp.migration.status.${status}`);
    expect(screen.queryByTestId("migration-report")).toBeNull();
  });

  it("shows an error and no stale report when the call fails", async () => {
    getDhcpMigration.mockRejectedValue(new Error("boom"));
    render(<DhcpMigrationPage />);
    expect(await screen.findByTestId("migration-error")).toHaveTextContent("dhcp.migration.loadFailed");
    expect(screen.queryByTestId("migration-report")).toBeNull();
  });

  it("offers no button that writes", async () => {
    render(<DhcpMigrationPage />);
    await screen.findByTestId("migration-report");
    expect(screen.queryByRole("button", { name: /apply|execute|migrate/i })).toBeNull();
  });
});

describe("1.45 H5: what must not be overlooked", () => {
  it("names an interface that has no DHCP after the move as a warning, also with the filter 'only attention' on", async () => {
    const r = report();
    r.interfaces[1] = { ...r.interfaces[1], no_dhcp: "interface_down", counts: { manual: 1 }, items: [item({ id: "opt1/interface/interface", interface: "opt1", category: "interface", source: "interface", verdict: "manual", reason: "interface_down" })] };
    r.notes = [...r.notes, "no_dhcp_after"];
    getDhcpMigration.mockResolvedValue(answer(r));
    render(<DhcpMigrationPage />);
    const warning = await screen.findByTestId("migration-no-dhcp");
    expect(warning).toHaveAttribute("role", "alert");
    expect(within(warning).getByTestId("migration-no-dhcp-opt1")).toHaveTextContent("dhcp.migration.reason.interface_down");
    expect(screen.getByTestId("migration-no-dhcp-badge-opt1")).toBeInTheDocument();
    expect(within(screen.getByTestId("migration-if-opt1")).getByText("interface")).toBeInTheDocument();     // the item stays in the filtered table
    expect(screen.getByTestId("migration-note-no_dhcp_after")).toBeInTheDocument();
  });

  it("shows no warning card when every interface keeps its DHCP", async () => {
    render(<DhcpMigrationPage />);
    await screen.findByTestId("migration-report");
    expect(screen.queryByTestId("migration-no-dhcp")).toBeNull();
    expect(screen.queryByTestId("migration-todo")).toBeNull();
  });

  it("lists the cases to do by hand by name, never a MAC address, and prints", async () => {
    const r = report({ todo: [{ interface: "lan", category: "staticmap", reason: "reservation_without_ip", name: "printer-a", named: true, item_id: "lan/staticmap/staticmap/1" },
                               { interface: "lan", category: "option", reason: "invalid_option_code", name: "numberoptions #2", named: false, item_id: "lan/option/numberoptions/2" }], todo_total: 3 });
    getDhcpMigration.mockResolvedValue(answer(r));
    const print = vi.spyOn(window, "print").mockImplementation(() => {});
    render(<DhcpMigrationPage />);
    const card = await screen.findByTestId("migration-todo");
    expect(within(card).getAllByTestId("migration-todo-name").map((n) => n.textContent)).toEqual(["printer-a", "numberoptions #2"]);
    expect(within(card).getByTestId("migration-todo-more")).toBeInTheDocument();
    expect(card.textContent).not.toMatch(/[0-9a-f]{2}(:[0-9a-f]{2}){5}/i);
    fireEvent.click(within(card).getByTestId("migration-todo-print"));
    expect(print).toHaveBeenCalled();
  });

  it("'ISC is off, go on' asks the server, says what still runs and keeps nothing", async () => {
    getMigrationIscState.mockReset();
    getMigrationIscState.mockResolvedValueOnce({ host_id: "h2", state: "running", installed: true, running: true, interfaces: ["lan", "opt1"], interfaces_known: true });
    render(<DhcpMigrationPage />);
    const step = await screen.findByTestId("migration-isc-step");
    expect(getMigrationIscState).not.toHaveBeenCalled();
    fireEvent.click(within(step).getByTestId("migration-isc-check"));
    expect(await within(step).findByTestId("migration-isc-running")).toHaveTextContent("dhcp.migration.iscState.running");
    expect(getMigrationIscState).toHaveBeenCalledWith("h2");
    getMigrationIscState.mockResolvedValueOnce({ host_id: "h2", state: "clear", installed: true, running: false, interfaces: [], interfaces_known: true });
    fireEvent.click(within(step).getByTestId("migration-isc-check"));
    expect(await within(step).findByTestId("migration-isc-clear")).toBeInTheDocument();
    expect(within(step).queryByTestId("migration-isc-running")).toBeNull();
    expect(getMigrationIscState).toHaveBeenCalledTimes(2);
  });
});

describe("the card on the DHCP page", () => {
  const network = { host_id: "h 1" } as HostNetwork;
  const services = (installed: boolean | null) => ({ backend: "isc", dnsmasq: { installed: false, enabled: false, running: false, interfaces: [] }, kea: { installed: false, enabled: false, running: false, interfaces: [] },
                                                      isc: { installed, enabled: true, running: true, interfaces: [] }, unavailable: [] }) as never;
  it("leads to the report of this firewall where ISC is installed", () => {
    render(<DhcpMigrationCard network={network} onChange={vi.fn()} readOnly={false} services={services(true)} />);
    expect(screen.getByTestId("dhcp-migration-link")).toHaveAttribute("href", "/network/dhcp/migration?host=h%201");
  });
  it.each([[false], [null]])("is not there when ISC is %s", (installed) => {
    const { container } = render(<DhcpMigrationCard network={network} onChange={vi.fn()} readOnly={false} services={services(installed)} />);
    expect(container).toBeEmptyDOMElement();
  });
});


describe("the checklist and the notes of the move report", () => {
  const pairHosts = [{ id: "h1", name: "fw-a", cluster_name: "pair" }, { id: "h2", name: "fw-b", cluster_name: "pair" }];
  const stepKeys = () => within(screen.getByTestId("migration-checklist")).getAllByRole("listitem").map((li) => li.getAttribute("data-testid"));

  it("promises the high availability of Kea to a pair and nothing of the kind to a pair on dnsmasq", async () => {
    listHosts.mockResolvedValue(pairHosts);
    const { unmount } = render(<DhcpMigrationPage />);
    await screen.findByTestId("migration-report");
    expect(stepKeys()).toEqual(expect.arrayContaining(["migration-step-backup_pair", "migration-step-create_pair_kea", "migration-step-check_pair_kea"]));
    unmount();
    getDhcpMigration.mockResolvedValue(answer(report({ target: "dnsmasq" }), "ok", "dnsmasq"));
    render(<DhcpMigrationPage />);
    await screen.findByTestId("migration-report");
    expect(stepKeys()).toEqual(expect.arrayContaining(["migration-step-create_pair_dnsmasq", "migration-step-check_pair_dnsmasq"]));
    expect(stepKeys().join()).not.toContain("kea");
  });

  it("is a single firewall when the other firewall of its cluster name is not registered", async () => {
    listHosts.mockResolvedValue([{ id: "h1", name: "fw-a", cluster_name: null }, { id: "h2", name: "fw-b", cluster_name: "pair" }]);
    render(<DhcpMigrationPage />);
    await screen.findByTestId("migration-report");
    expect(stepKeys()).toContain("migration-step-backup_single");
  });

  it("says when the option values were left out and when the print shows only what needs attention", async () => {
    getDhcpMigration.mockResolvedValue(answer(report({ values_hidden: true })));
    render(<DhcpMigrationPage />);
    expect(await screen.findByTestId("migration-values-hidden")).toHaveTextContent("dhcp.migration.valuesHidden");
    expect(screen.getByTestId("migration-print-filter")).toHaveTextContent("dhcp.migration.printFilter");
    fireEvent.click(screen.getByLabelText("dhcp.migration.onlyAttention"));
    expect(screen.queryByTestId("migration-print-filter")).toBeNull();
  });

  it("does not mention the hidden values when they are there", async () => {
    render(<DhcpMigrationPage />);
    await screen.findByTestId("migration-report");
    expect(screen.queryByTestId("migration-values-hidden")).toBeNull();
  });
});

describe("RV38: the print of the move report", () => {
  const printOnly = (el: Element | null) => el?.getAttribute("class")?.includes("print:block");
  it("starts with the logo, before the title; back arrow and info icon stay off the paper", async () => {
    render(<DhcpMigrationPage />);
    await screen.findByTestId("migration-report");
    const logo = document.querySelector("svg title")?.closest("svg") ?? null;
    const title = screen.getByRole("heading", { level: 1 });
    expect(printOnly(logo)).toBe(true);
    expect(logo!.compareDocumentPosition(title) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(document.querySelectorAll("svg title")).toHaveLength(1);
    expect(screen.getByRole("link", { name: "dhcp.migration.back" }).className).toContain("print:hidden");
    expect(title.querySelector(".print\\:hidden")).not.toBeNull();
  });

  it("the page of a firewall without ISC has the logo too", async () => {
    getDhcpMigration.mockResolvedValue(answer(null, "none"));
    render(<DhcpMigrationPage />);
    await screen.findByTestId("migration-status");
    expect(printOnly(document.querySelector("svg title")?.closest("svg") ?? null)).toBe(true);
  });
});
