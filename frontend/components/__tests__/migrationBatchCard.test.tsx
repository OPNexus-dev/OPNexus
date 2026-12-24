import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NETWORK_CHANGED_EVENT } from "@/lib/events";
import type { MigrationBatchAnswer, MigrationItem, MigrationReport } from "@/lib/dhcpMigration";

const planMigrationBatch = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: { planMigrationBatch: (...a: unknown[]) => planMigrationBatch(...a) },
}));
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({
    language: "en", locale: "en-GB", setLanguage: () => {},
    t: (key: string, params?: Record<string, string | number>) => (params ? `${key} ${Object.values(params).join("|")}` : key),
    ts: (s: string) => s,
    errorMessage: (e: unknown, fallback = "common.requestFailed") => (e as { code?: string } | null)?.code ?? fallback,
  }),
}));
const modal = { props: null as null | Record<string, unknown> };
vi.mock("@/components/network/NetworkBatchModal", () => ({
  NetworkBatchModal: (props: Record<string, unknown> & { onClose: () => void; onDone: () => void }) => {
    modal.props = props;
    return <div data-testid="batch-modal"><button onClick={props.onDone}>finish</button><button onClick={props.onClose}>close</button></div>;
  },
}));

import { MigrationBatchCard } from "@/components/network/MigrationBatchCard";

const tgt = [{ kind: "kea_subnet", ref: "s", fields: {}, refs: {} }] as unknown as MigrationItem["targets"];
const item = (over: Partial<MigrationItem>): MigrationItem => ({
  id: "x", interface: "lan", category: "network", source: "subnet", verdict: "direct", reason: "", hints: [], params: {}, targets: tgt, depends_on: [], subject: null, ...over,
});
const stats = { total: 2, in_pool: 0, without_ip: 1, with_own_options: 0, with_client_id: 0, mac_on_other_interface: 0 };
const report = (over: Partial<MigrationReport> = {}): MigrationReport => ({
  target: "kea",
  interfaces: [{
    key: "lan", label: "LAN", enabled: true, network: "192.0.2.0/24", address: "192.0.2.1", vips: [], no_dhcp: "", counts: {}, staticmaps: stats,
    items: [
      item({ id: "lan/network/subnet" }),
      item({ id: "lan/staticmap/1", category: "staticmap", params: { n: 1 } }),
      item({ id: "lan/staticmap/2", category: "staticmap", verdict: "manual", reason: "reservation_without_ip", targets: [], params: { n: 2 } }),
    ],
  }, { key: "opt1", label: "", enabled: false, network: "", address: "", vips: [], no_dhcp: "", counts: {}, staticmaps: stats, items: [] }],
  summary: {}, categories: {}, reasons: {}, notes: [],
  todo: [], todo_total: 0,
  stats: { interfaces: 2, interfaces_no_dhcp: 0, enabled_interfaces: 1, interfaces_without_ipv4: 0, ranges: 0, pools: 0, staticmaps: 2, staticmaps_skipped: 0, staticmaps_in_pool: 0, staticmaps_without_ip: 1,
           staticmaps_with_own_options: 0, staticmaps_with_client_id: 0, macs_on_several_interfaces: 0, failover_interfaces: 0, ddns_interfaces: 0 },
  details_hidden: false, values_hidden: false, fingerprint: "fp-1", ...over,
});
const planAnswer = (over: Partial<MigrationBatchAnswer["plan"] & object> = {}, top: Partial<MigrationBatchAnswer> = {}): MigrationBatchAnswer => ({
  host_id: "h1", target: "kea", interface: "lan", isc_status: "ok", blocks: [], valid_for_s: 300, planned_at: 1_700_000_000,
  plan: {
    items: [{ kind: "kea_subnet", action: "add", fields: { subnet: "192.0.2.0/24" } }, { kind: "kea_reservation", action: "add", fields: { subnet: "$ref:0", hw_address: "00:00:5e:00:53:01" } }],
    rows: [], counts: { kea_subnet: 1, kea_reservation: 1 }, remaining: 0, already_present: 0, skipped: [], skipped_total: 0, unknown_selected: 0, notes: [], reservations_hidden: false, ...over,
  },
  ...top,
});

const renderCard = (r = report(), onApplied = vi.fn()) => { render(<MigrationBatchCard hostId="h1" hostName="fw-a" report={r} onApplied={onApplied} />); return onApplied; };
const prepare = async () => { await act(async () => { fireEvent.click(screen.getByTestId("migration-batch-prepare")); }); };

beforeEach(() => { planMigrationBatch.mockReset(); modal.props = null; vi.useRealTimers(); });
afterEach(() => { vi.useRealTimers(); });

describe("the stage 2 card of the move report", () => {
  it("says so when there is no interface that can be planned", () => {
    renderCard(report({ interfaces: [report().interfaces[1]] }));
    expect(screen.getByTestId("migration-batch-none")).toBeInTheDocument();
  });

  it("asks for the interface with the ticked elements, never an assignment without an address (it is manual: Kea refuses it)", async () => {
    planMigrationBatch.mockResolvedValue(planAnswer());
    renderCard();
    await prepare();
    expect(planMigrationBatch).toHaveBeenCalledWith("h1", { interface: "lan", selected: ["lan/network/subnet", "lan/staticmap/1"], report_fingerprint: "fp-1" });
  });

  it("without the assignments in the report the reservations cannot be chosen", async () => {
    planMigrationBatch.mockResolvedValue(planAnswer());
    renderCard(report({ details_hidden: true }));
    expect(screen.getByTestId("migration-batch-hidden")).toBeInTheDocument();
    expect(screen.getByLabelText("dhcp.migration.batch.groupReservations")).toBeDisabled();
    await prepare();
    expect(planMigrationBatch.mock.calls[0][1].selected).toEqual(["lan/network/subnet"]);
  });

  it("an open prerequisite is shown and nothing can be applied", async () => {
    planMigrationBatch.mockResolvedValue(planAnswer({}, { plan: null, blocks: [{ code: "kea_serves_interface", params: { interface: "lan" } }] }));
    renderCard();
    await prepare();
    expect(screen.getByTestId("migration-batch-block-kea_serves_interface")).toHaveTextContent("dhcp.migration.block.kea_serves_interface lan");
    expect(screen.queryByTestId("migration-batch-apply")).toBeNull();
  });

  it("hands the rows to the batch dialog with the source migration, and nothing is written before", async () => {
    planMigrationBatch.mockResolvedValue(planAnswer());
    renderCard();
    await prepare();
    expect(screen.queryByTestId("batch-modal")).toBeNull();
    fireEvent.click(screen.getByTestId("migration-batch-apply"));
    const request = modal.props?.request as { source: string; items: unknown[]; label: string };
    expect(request.source).toBe("migration");
    expect((request as unknown as { planned_at: number }).planned_at).toBe(1_700_000_000);       // the server refuses a migration batch without its plan time
    expect(request.items).toHaveLength(2);
    expect(request.label.length).toBeLessThanOrEqual(120);
    expect(modal.props?.hostId).toBe("h1");
  });

  it("after the batch it tells so, announces the change and asks the page to read the report again", async () => {
    planMigrationBatch.mockResolvedValue(planAnswer({ remaining: 30 }));
    const onApplied = renderCard();
    const changed = vi.fn();
    window.addEventListener(NETWORK_CHANGED_EVENT, changed);
    await prepare();
    expect(screen.getByTestId("migration-batch-remaining")).toHaveTextContent("30");
    fireEvent.click(screen.getByTestId("migration-batch-apply"));
    fireEvent.click(screen.getByText("finish"));
    window.removeEventListener(NETWORK_CHANGED_EVENT, changed);
    expect(changed).toHaveBeenCalled();
    // RV15a H2: "done" does not close the dialog (its result view is what comes next); the report is read again when it is closed
    expect(screen.getByTestId("batch-modal")).toBeInTheDocument();
    expect(onApplied).not.toHaveBeenCalled();
    fireEvent.click(screen.getByText("close"));
    expect(onApplied).toHaveBeenCalledTimes(1);
    expect(screen.queryByTestId("batch-modal")).toBeNull();
    expect(screen.getByTestId("migration-batch-done")).toHaveTextContent("dhcp.migration.batch.doneMore 30");
    // what it planned exists now: the old plan is gone (it could be applied twice otherwise), and the way back is explained
    expect(screen.queryByTestId("migration-batch-plan")).toBeNull();
    expect(screen.queryByTestId("migration-batch-apply")).toBeNull();
    expect(screen.getByTestId("migration-batch-undo")).toHaveTextContent("dhcp.migration.batch.undo");
  });

  it("an empty plan offers nothing to apply and says what is there already", async () => {
    planMigrationBatch.mockResolvedValue(planAnswer({ items: [], counts: {}, already_present: 4 }));
    renderCard();
    await prepare();
    expect(screen.getByTestId("migration-batch-empty")).toBeInTheDocument();
    expect(screen.getByTestId("migration-batch-present")).toHaveTextContent("4");
    expect(screen.queryByTestId("migration-batch-apply")).toBeNull();
  });

  it("counts the skipped elements by reason", async () => {
    const sk = (id: string, reason: string) => ({ id, category: "range", source: "range", verdict: "manual" as const, reason });
    planMigrationBatch.mockResolvedValue(planAnswer({ skipped: [sk("a", "not_selected"), sk("b", "not_selected"), sk("c", "client_id_unverified")], skipped_total: 3 }));
    renderCard();
    await prepare();
    expect(screen.getByTestId("migration-batch-skipped")).toHaveTextContent("dhcp.migration.skip.not_selected");
    expect(screen.getByTestId("migration-batch-skipped")).toHaveTextContent("dhcp.migration.reason.client_id_unverified");
  });

  it("a plan that is too old cannot be applied any more", async () => {
    vi.useFakeTimers();
    planMigrationBatch.mockResolvedValue(planAnswer({}, { valid_for_s: 300 }));
    renderCard();
    await prepare();
    expect(screen.getByTestId("migration-batch-apply")).not.toBeDisabled();
    await act(async () => { vi.advanceTimersByTime(301_000); });
    expect(screen.getByTestId("migration-batch-stale")).toBeInTheDocument();
    expect(screen.getByTestId("migration-batch-apply")).toBeDisabled();
  });

  it("a failed call shows the error and no old plan", async () => {
    planMigrationBatch.mockResolvedValueOnce(planAnswer());
    renderCard();
    await prepare();
    expect(screen.getByTestId("migration-batch-plan")).toBeInTheDocument();
    planMigrationBatch.mockRejectedValueOnce({ code: "rate_limited" });
    await prepare();
    await waitFor(() => expect(screen.getByTestId("migration-batch-error")).toHaveTextContent("rate_limited"));
    expect(screen.queryByTestId("migration-batch-plan")).toBeNull();
  });

  it("switching the interface drops the plan of the other one", async () => {
    const r = report();
    r.interfaces.push({ ...r.interfaces[0], key: "opt2", label: "DMZ", network: "198.51.100.0/24", items: [] });
    planMigrationBatch.mockResolvedValue(planAnswer());
    renderCard(r);
    await prepare();
    expect(screen.getByTestId("migration-batch-plan")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("dhcp.migration.batch.interface"), { target: { value: "opt2" } });
    expect(screen.queryByTestId("migration-batch-plan")).toBeNull();
  });
});


describe("1.45 H5 (a): a virtual IP as DNS server and router", () => {
  const withVips = () => {
    const r = report();
    r.interfaces[0] = { ...r.interfaces[0], vips: [{ address: "192.0.2.2", mode: "carp", vhid: "10" }], items: [item({ id: "lan/network/subnet", hints: ["autocollect_filled_on_save"] }), ...r.interfaces[0].items.slice(1)] };
    return r;
  };

  it("offers the choice where ISC sends the interface address and sends only a chosen virtual IP", async () => {
    planMigrationBatch.mockResolvedValue(planAnswer());
    renderCard(withVips());
    expect(screen.getByTestId("migration-vip-dns")).toBeInTheDocument();
    await prepare();
    expect(planMigrationBatch.mock.calls[0][1]).not.toHaveProperty("dns_override");          // the default: the interface address, nothing is sent
    fireEvent.change(screen.getByLabelText("dhcp.migration.vip.dns"), { target: { value: "192.0.2.2" } });
    fireEvent.change(screen.getByLabelText("dhcp.migration.vip.gateway"), { target: { value: "192.0.2.2" } });
    await prepare();
    expect(planMigrationBatch.mock.calls[1][1]).toMatchObject({ interface: "lan", dns_override: { lan: "192.0.2.2" }, gateway_override: { lan: "192.0.2.2" } });
  });

  it("offers nothing without a virtual IP, or where ISC sets the value itself", () => {
    renderCard();
    expect(screen.queryByTestId("migration-vip-dns")).toBeNull();
    const r = withVips();
    r.interfaces[0].items = [item({ id: "lan/network/subnet" }), ...r.interfaces[0].items.slice(1)];      // collection off, no `dns_default_interface` item: ISC names its own DNS
    renderCard(r);
    expect(screen.queryByTestId("migration-vip-dns")).toBeNull();
  });

  it("drops a plan that was made before the choice changed", async () => {
    planMigrationBatch.mockResolvedValue(planAnswer());
    renderCard(withVips());
    await prepare();
    expect(await screen.findByTestId("migration-batch-plan")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("dhcp.migration.vip.dns"), { target: { value: "192.0.2.2" } });
    expect(screen.queryByTestId("migration-batch-plan")).toBeNull();
  });

  it("1.45 K2: asks for the switch-Kea-on row only when the box is ticked, and drops an older plan when it is toggled", async () => {
    planMigrationBatch.mockResolvedValue(planAnswer({ enables_kea: true, notes: ["kea_switched_on_by_batch"] }));
    renderCard();
    await prepare();
    expect(planMigrationBatch.mock.calls[0][1]).not.toHaveProperty("enable_kea");
    expect(screen.getByTestId("migration-batch-plan")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("migration-batch-enable-kea"));
    expect(screen.queryByTestId("migration-batch-plan")).not.toBeInTheDocument();
    await prepare();
    expect(planMigrationBatch.mock.calls[1][1]).toMatchObject({ interface: "lan", enable_kea: true });
    expect(screen.getByTestId("migration-batch-note-kea_switched_on_by_batch")).toBeInTheDocument();
  });
});
