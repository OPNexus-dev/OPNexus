import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { BatchPreview, BatchRequest, BatchResult } from "@/lib/networkBatch";

// The result of a batch lists every row (1.44 Phase 2, P2-21) and offers "Undo" for the whole batch: the same dialog opens again with the counter-batch.
const previewNetworkBatch = vi.fn();
const executeNetworkBatch = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: { previewNetworkBatch: (...a: unknown[]) => previewNetworkBatch(...a), executeNetworkBatch: (...a: unknown[]) => executeNetworkBatch(...a) },
}));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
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

import { NetworkBatchModal } from "@/components/network/NetworkBatchModal";

const REQUEST: BatchRequest = { items: [
  { kind: "dns_host", action: "add", fields: { hostname: "host-a", domain: "example.test", rr: "A", server: "192.0.2.10" } },
  { kind: "dns_host", action: "set", uuid: "u-b", fields: { server: "192.0.2.99" } },
], source: "csv", label: "import" };
const row = (index: number, kind: string, action: string, uuid: string | null, changes: { field: string; before: string | null; after: string | null }[]) =>
  ({ index, kind, action, uuid, verdict: "change", changes, labels: {}, risks: [], warnings: [], blocks: [], error: null, ref: null, lossy_fields: [] });
const PLAN = {
  token: "b".repeat(64), can_execute: true, requires_acknowledgement: false, host_id: "h1", host_name: "fw-a", management_device: null,
  rows: [row(0, "dns_host", "add", null, [{ field: "hostname", before: null, after: "host-a" }]), row(1, "dns_host", "set", "u-b", [{ field: "server", before: "192.0.2.11", after: "192.0.2.99" }])],
  risks: [], warnings: [], blocks: [], services: ["unbound"], ha: {}, counts: { rows: 2, new: 1, change: 1, same: 0, error: 0, writes: 2 }, revisions_max: 4, budget_s: 270,
} as unknown as BatchPreview;
const RESULT = (over: Partial<BatchResult> = {}) => ({
  status: "applied", batch_id: "b1", backup_id: "backup.xml", created: { "0": "u-new" }, apply: { unbound: "ok" }, verified: true, unverified_rows: [], duration_ms: 5,
  rows: [{ index: 0, kind: "dns_host", action: "add", uuid: "u-new", verified: true, mismatches: [] }, { index: 1, kind: "dns_host", action: "set", uuid: "u-b", verified: true, mismatches: [] }],
  ...over,
}) as unknown as BatchResult;

async function applied(result: BatchResult) {
  previewNetworkBatch.mockResolvedValue(PLAN);
  executeNetworkBatch.mockResolvedValue(result);
  render(<NetworkBatchModal hostId="h1" hostName="fw-a" request={REQUEST} onClose={vi.fn()} onDone={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: "network.batch.apply" }));
  await screen.findByTestId("batch-done");
}

beforeEach(() => {
  document.body.replaceChildren();
  previewNetworkBatch.mockReset();
  executeNetworkBatch.mockReset();
});

describe("result of a batch", () => {
  it("lists every row with what was read back, and names the fields of a row that read back differently", async () => {
    await applied(RESULT({ verified: false, unverified_rows: [1], rows: [
      { index: 0, kind: "dns_host", action: "add", uuid: "u-new", verified: true, mismatches: [] },
      { index: 1, kind: "dns_host", action: "set", uuid: "u-b", verified: false, mismatches: ["server"] },
      { index: 2, kind: "dns_host", action: "del", uuid: "u-c", verified: null, mismatches: [] },
    ] }));
    expect(within(screen.getByTestId("batch-result-0")).getByText("network.batch.result.ok")).toBeInTheDocument();
    const second = screen.getByTestId("batch-result-1");
    expect(within(second).getByText("network.batch.result.mismatch")).toBeInTheDocument();
    expect(second).toHaveTextContent("network.field.server");
    expect(within(screen.getByTestId("batch-result-2")).getByText("network.batch.result.unchecked")).toBeInTheDocument();
  });

  it("undo: opens the same dialog with the counter-batch (last row first, source undo), sends nothing yet, and shows the banner", async () => {
    await applied(RESULT());
    fireEvent.click(screen.getByRole("button", { name: "network.batch.undo" }));
    expect(await screen.findByTestId("batch-undo-banner")).toHaveTextContent("network.batch.undoBanner");
    expect(executeNetworkBatch).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(previewNetworkBatch).toHaveBeenCalledTimes(2));
    expect(previewNetworkBatch.mock.calls[1][1]).toEqual({
      source: "undo", label: "network.batch.undoLabel import",
      items: [{ kind: "dns_host", action: "set", uuid: "u-b", fields: { server: "192.0.2.11" } }, { kind: "dns_host", action: "del", uuid: "u-new", fields: {} }],
    });
  });

  it("a batch opened from the history sends the entry it takes back with the execute", async () => {
    previewNetworkBatch.mockResolvedValue(PLAN);
    executeNetworkBatch.mockResolvedValue(RESULT());
    const request = { ...REQUEST, source: "undo" as const, undo_of: "11111111-1111-4111-8111-111111111111" };
    render(<NetworkBatchModal hostId="h1" hostName="fw-a" request={request} onClose={vi.fn()} onDone={vi.fn()} />);
    fireEvent.click(await screen.findByRole("button", { name: "network.batch.apply" }));
    await screen.findByTestId("batch-done");
    expect(executeNetworkBatch.mock.calls[0][1]).toMatchObject({ undo_of: "11111111-1111-4111-8111-111111111111", source: "undo" });
  });

  it("undo: offers nothing when the batch cannot be taken back (a written add without a known uuid)", async () => {
    await applied(RESULT({ created: {}, rows: [{ index: 0, kind: "dns_host", action: "add", uuid: null, verified: true, mismatches: [] }] as BatchResult["rows"] }));
    expect(screen.queryByTestId("batch-undo")).toBeNull();
  });
});
