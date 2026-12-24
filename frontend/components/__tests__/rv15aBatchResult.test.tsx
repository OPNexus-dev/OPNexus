import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { CsvParse } from "@/lib/networkCsv";
import type { MigrationBatchAnswer, MigrationReport } from "@/lib/dhcpMigration";

// RV15a H2: the CSV import and the DHCP migration used to close the batch dialog in `onDone`: the result view (rows that were not confirmed, the sync notice for the
// partner of a CARP pair, Undo) was never seen. Here the REAL batch dialog is used (the older tests of both cards replace it).
const m = vi.hoisted(() => ({
  previewNetworkBatch: vi.fn(), executeNetworkBatch: vi.fn(), parseNetworkCsv: vi.fn(), planMigrationBatch: vi.fn(), exportNetworkCsv: vi.fn(),
}));
vi.mock("@/lib/api", async (importOriginal) => ({ ...(await importOriginal<typeof import("@/lib/api")>()), api: m }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/usePermissions", () => ({ useHolds: () => true, useCan: () => true }));
vi.mock("@/components/ApprovalRequestDialog", () => ({
  useApproval: () => ({ requires: () => false, guard: async (run: () => Promise<unknown>) => ({ pending: false, value: await run() }) }),
}));
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({
    language: "en", locale: "en-GB", setLanguage: () => {},
    t: (key: string, params?: Record<string, string | number>) => (params ? `${key} ${Object.values(params).join("|")}` : key),
    ts: (s: string) => s,
    errorMessage: (e: unknown, fallback = "common.requestFailed") => (e as { code?: string } | null)?.code ?? fallback,
  }),
}));

import { CsvCard } from "@/components/network/CsvCard";
import { MigrationBatchCard } from "@/components/network/MigrationBatchCard";

const TOKEN = "c".repeat(64);
const row = (index: number) => ({
  index, kind: "kea_subnet", action: "add", uuid: null, verdict: "new", changes: [{ field: "subnet", before: null, after: "192.0.2.0/24" }], labels: {},
  risks: [], warnings: [], blocks: [], error: null, ref: null, lossy_fields: [],
});
const preview = () => ({
  token: TOKEN, can_execute: true, requires_acknowledgement: false, host_id: "h1", host_name: "fw-a", management_device: null, rows: [row(0)], risks: [], warnings: [], blocks: [],
  services: ["kea"], ha: {}, counts: { rows: 1, new: 1, change: 0, same: 0, error: 0, writes: 1 }, revisions_max: 4, budget_s: 270,
});
const unverified = () => ({
  status: "applied", batch_id: "b1", backup_id: "x.xml", created: { "0": "u1" }, rows: [], apply: { kea: "ok" }, verified: false, unverified_rows: [0], duration_ms: 5,
  ha_sync: [{ item: "kea", receivers: ["fw-b"] }],
});

const parsed = (): CsvParse => ({
  kind: "kea_reservation", encoding: "utf-8", delimiter: ",", columns: [],
  rows: [{ line: 2, verdict: "new", label: "192.0.2.71", uuid: null, values: {}, changes: [], error: null }],
  counts: { rows: 1, new: 1, change: 0, same: 0, error: 0 },
  batch: { items: [{ kind: "kea_reservation", action: "add", fields: { ip_address: "192.0.2.71" } }], source: "csv", label: "CSV kea_reservation" },
  lines: [2], can_preview: true,
});
function file(text: string) {
  const f = new File([text], "x.csv", { type: "text/csv" });
  Object.defineProperty(f, "arrayBuffer", { value: async () => new TextEncoder().encode(text).buffer });
  return f;
}

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  m.previewNetworkBatch.mockResolvedValue(preview());
  m.executeNetworkBatch.mockResolvedValue(unverified());
});

describe("CSV import", () => {
  it("keeps the result view (unconfirmed rows, sync notice) up after 'Apply', says so in amber, and a second file does not open the dialog by itself", async () => {
    m.parseNetworkCsv.mockResolvedValue(parsed());
    render(<CsvCard hostId="h1" hostName="fw-a" kinds={["kea_reservation"]} readOnly={false} testId="csv" />);
    const pick = async () => { fireEvent.click(screen.getByTestId("csv-import-kea_reservation")); await act(async () => { fireEvent.change(screen.getByTestId("csv-file"), { target: { files: [file("x")] } }); }); };
    await pick();
    fireEvent.click(screen.getByTestId("csv-apply"));
    const apply = await screen.findByRole("button", { name: "network.batch.apply" });
    await waitFor(() => expect(apply).not.toBeDisabled());
    fireEvent.click(apply);
    await screen.findByTestId("batch-done");
    expect(screen.getByTestId("hasync-notice")).toBeInTheDocument();
    expect(screen.queryByTestId("csv-result")).toBeNull();      // the parse is gone behind the dialog ...
    expect(screen.getByTestId("batch-done")).toBeInTheDocument();    // ... but the dialog stays
    expect(screen.getByTestId("csv-done-unverified")).toBeInTheDocument();
    expect(screen.queryByTestId("csv-done")).toBeNull();
    fireEvent.click(within(screen.getByTestId("batch-done")).getByRole("button", { name: "common.close" }));
    expect(screen.queryByTestId("batch-done")).toBeNull();
    // a new file is only parsed: the batch dialog opens with "Check and apply", not by itself
    await pick();
    expect(m.parseNetworkCsv).toHaveBeenCalledTimes(2);
    expect(screen.getByTestId("csv-result")).toBeInTheDocument();
    expect(m.previewNetworkBatch).toHaveBeenCalledTimes(1);
  });
});

describe("DHCP migration", () => {
  const stats = { total: 0, in_pool: 0, without_ip: 0, with_own_options: 0, with_client_id: 0, mac_on_other_interface: 0 };
  const report = (): MigrationReport => ({
    target: "kea",
    interfaces: [{ key: "lan", label: "LAN", enabled: true, network: "192.0.2.0/24", address: "192.0.2.1", vips: [], no_dhcp: "", counts: {}, staticmaps: stats,
      items: [{ id: "lan/network/subnet", interface: "lan", category: "network", source: "subnet", verdict: "direct", reason: "", hints: [], params: {}, targets: [{ kind: "kea_subnet", ref: "s", fields: {}, refs: {} }], depends_on: [], subject: null }] }],
    summary: {}, categories: {}, reasons: {}, notes: [], todo: [], todo_total: 0,
    stats: { interfaces: 1, interfaces_no_dhcp: 0, enabled_interfaces: 1, interfaces_without_ipv4: 0, ranges: 0, pools: 0, staticmaps: 0, staticmaps_skipped: 0, staticmaps_in_pool: 0, staticmaps_without_ip: 0,
             staticmaps_with_own_options: 0, staticmaps_with_client_id: 0, macs_on_several_interfaces: 0, failover_interfaces: 0, ddns_interfaces: 0 },
    details_hidden: false, values_hidden: false, fingerprint: "fp-1",
  } as unknown as MigrationReport);
  const answer = (): MigrationBatchAnswer => ({
    host_id: "h1", target: "kea", interface: "lan", isc_status: "ok", blocks: [], valid_for_s: 300, planned_at: 1_700_000_000,
    plan: { items: [{ kind: "kea_subnet", action: "add", fields: { subnet: "192.0.2.0/24" } }], rows: [], counts: { kea_subnet: 1 }, remaining: 0, already_present: 0, skipped: [], skipped_total: 0,
            unknown_selected: 0, notes: [], reservations_hidden: false },
  } as unknown as MigrationBatchAnswer);

  it("shows the result of the batch (not confirmed rows, sync notice), tells so in amber, and reads the report again only when the dialog is closed", async () => {
    m.planMigrationBatch.mockResolvedValue(answer());
    const onApplied = vi.fn();
    render(<MigrationBatchCard hostId="h1" hostName="fw-a" report={report()} onApplied={onApplied} />);
    await act(async () => { fireEvent.click(screen.getByTestId("migration-batch-prepare")); });
    fireEvent.click(screen.getByTestId("migration-batch-apply"));
    const apply = await screen.findByRole("button", { name: "network.batch.apply" });
    await waitFor(() => expect(apply).not.toBeDisabled());
    fireEvent.click(apply);
    await screen.findByTestId("batch-done");
    expect(screen.getByTestId("hasync-notice")).toBeInTheDocument();
    expect(screen.getByTestId("migration-batch-done")).toHaveTextContent("dhcp.migration.batch.doneUnverified");
    expect(screen.getByTestId("migration-batch-done").querySelector("p")?.className).toContain("amber");
    expect(onApplied).not.toHaveBeenCalled();
    fireEvent.click(within(screen.getByTestId("batch-done")).getByRole("button", { name: "common.close" }));
    expect(onApplied).toHaveBeenCalledTimes(1);
    expect(screen.queryByTestId("batch-done")).toBeNull();
  });
});
