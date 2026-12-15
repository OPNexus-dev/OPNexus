import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { BatchPreview, BatchRequest, BatchResult } from "@/lib/networkBatch";

const previewNetworkBatch = vi.fn();
const executeNetworkBatch = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: {
    previewNetworkBatch: (...a: unknown[]) => previewNetworkBatch(...a),
    executeNetworkBatch: (...a: unknown[]) => executeNetworkBatch(...a),
  },
}));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
// The approval duty: a test switches it on with `approval.on` (then the call is refused the way the server refuses it and the dialog asks for a request).
const approval = { on: false, asked: 0 };
vi.mock("@/components/ApprovalRequestDialog", () => ({
  useApproval: () => ({
    requires: () => approval.on,
    guard: async (run: () => Promise<unknown>) => {
      if (approval.on) { approval.asked += 1; return { pending: true, request: {} }; }
      return { pending: false, value: await run() };
    },
  }),
}));
// The text of a key plus its parameters, so a test can see which values went into a sentence. The error text is the code of the refusal.
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({
    language: "en", locale: "en-GB", setLanguage: () => {},
    t: (key: string, params?: Record<string, string | number>) => (params ? `${key} ${Object.values(params).join("|")}` : key),
    ts: (s: string) => s,
    errorMessage: (e: unknown, fallback = "common.requestFailed") => (e as { code?: string } | null)?.code ?? fallback,
  }),
}));

import { NetworkBatchModal } from "@/components/network/NetworkBatchModal";
import { BatchHarness, sampleBatch } from "@/test/networkBatch";

const HOST = "fw-a.example.test";
const REQUEST: BatchRequest = {
  items: [
    { kind: "kea_subnet", action: "add", fields: { subnet: "192.0.2.0/24", pools: "192.0.2.100-192.0.2.150" } },
    { kind: "kea_reservation", action: "add", fields: { subnet: "$ref:0", ip_address: "192.0.2.50", hw_address: "00:00:5e:00:53:50" } },
  ],
  source: "csv", label: "import",
};
const TOKEN = "b".repeat(64);

const row = (index: number, over: Record<string, unknown> = {}) => ({
  index, kind: "kea_subnet", action: "add", uuid: null, verdict: "new", changes: [{ field: "subnet", before: null, after: "192.0.2.0/24" }], labels: {},
  risks: [], warnings: [], blocks: [], error: null, ref: null, lossy_fields: [], ...over,
});
const plan = (over: Partial<BatchPreview> = {}): BatchPreview => ({
  token: TOKEN, can_execute: true, requires_acknowledgement: false, host_id: "h1", host_name: HOST, management_device: null,
  rows: [row(0), row(1, { kind: "kea_reservation", changes: [{ field: "ip_address", before: null, after: "192.0.2.50" }], ref: { field: "subnet", index: 0 } })] as BatchPreview["rows"],
  risks: [], warnings: [], blocks: [], services: ["kea"], ha: {}, counts: { rows: 2, new: 2, change: 0, same: 0, error: 0, writes: 2 }, revisions_max: 4, budget_s: 270, ...over,
});
const done = (over: Partial<BatchResult> = {}): BatchResult => ({
  status: "applied", batch_id: "b1", backup_id: "backup.xml", created: { "0": "u1", "1": "u2" }, rows: [], apply: { kea: "ok" }, verified: true, unverified_rows: [], duration_ms: 10, ...over,
});

const open = () => render(<NetworkBatchModal hostId="h1" hostName={HOST} request={REQUEST} onClose={vi.fn()} onDone={vi.fn()} />);
const applyButton = () => screen.getByRole("button", { name: "network.batch.apply" });

beforeEach(() => {
  previewNetworkBatch.mockReset();
  executeNetworkBatch.mockReset();
  approval.on = false;
  approval.asked = 0;
});

describe("NetworkBatchModal", () => {
  it("checks the batch once when it opens (nothing is written) and shows every row with its state, the reference and the budget", async () => {
    previewNetworkBatch.mockResolvedValue(plan());
    open();
    expect(await screen.findByTestId("batch-rows")).toBeInTheDocument();
    expect(previewNetworkBatch).toHaveBeenCalledTimes(1);
    expect(previewNetworkBatch).toHaveBeenCalledWith("h1", REQUEST);
    expect(executeNetworkBatch).not.toHaveBeenCalled();
    expect(screen.getByTestId("batch-summary")).toHaveTextContent("network.batch.summary 2|2|0|0|0");
    expect(within(screen.getByTestId("batch-row-1")).getByText("network.batch.refTo 1")).toBeInTheDocument();
    expect(within(screen.getByTestId("batch-row-0")).getByText("network.batch.verdict.new")).toBeInTheDocument();
    expect(screen.getByText("network.batch.budget 270")).toBeInTheDocument();
    expect(applyButton()).toBeEnabled();
  });

  it("applies with the preview token and the codes of the risks on screen, then shows the result and tells the page", async () => {
    previewNetworkBatch.mockResolvedValue(plan({
      requires_acknowledgement: true,
      risks: [{ code: "hostname_dns", params: { host: "x" }, rows: [0] }, { code: "batch_del_not_restorable", params: { fields: "a" }, rows: [1] }],
    }));
    executeNetworkBatch.mockResolvedValue(done());
    const onDone = vi.fn();
    render(<NetworkBatchModal hostId="h1" hostName={HOST} request={REQUEST} onClose={vi.fn()} onDone={onDone} />);
    await screen.findByTestId("batch-risks");
    expect(screen.getByTestId("batch-risks-hostname_dns")).toHaveTextContent("network.risks.hostname_dns");
    expect(applyButton()).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox"));
    expect(applyButton()).toBeDisabled();
    fireEvent.change(screen.getByRole("textbox"), { target: { value: HOST } });
    expect(applyButton()).toBeEnabled();
    fireEvent.click(applyButton());
    await screen.findByTestId("batch-done");
    expect(executeNetworkBatch).toHaveBeenCalledWith("h1", REQUEST, TOKEN, true, ["hostname_dns", "batch_del_not_restorable"]);
    expect(screen.getByText("network.batch.doneOk")).toBeInTheDocument();
    expect(onDone).toHaveBeenCalledTimes(1);
  });

  it("1.45 K2: a batch saved without applying says so, offers no undo and tells the caller (onSaved) with the batch id", async () => {
    previewNetworkBatch.mockResolvedValue(plan({ deferred: true }));
    executeNetworkBatch.mockResolvedValue(done({ status: "saved", batch_id: "b-saved", apply: {} }));
    const onSaved = vi.fn();
    const onDone = vi.fn();
    render(<NetworkBatchModal hostId="h1" hostName={HOST} request={{ ...REQUEST, defer_apply: true }} onClose={vi.fn()} onDone={onDone} onSaved={onSaved} />);
    await screen.findByTestId("batch-rows");
    fireEvent.click(applyButton());
    await screen.findByTestId("batch-done");
    expect(executeNetworkBatch).toHaveBeenCalledWith("h1", { ...REQUEST, defer_apply: true }, TOKEN, false, []);
    expect(screen.getByText("network.batch.doneSaved")).toBeInTheDocument();
    expect(screen.getByTestId("batch-saved-hint")).toHaveTextContent("network.batch.savedHint");
    expect(screen.queryByTestId("batch-undo")).not.toBeInTheDocument();
    expect(onSaved).toHaveBeenCalledWith(expect.objectContaining({ status: "saved", batch_id: "b-saved" }));
    expect(onDone).toHaveBeenCalledTimes(1);
  });

  it("shows a row that read back differently as such, with its row number", async () => {
    previewNetworkBatch.mockResolvedValue(plan());
    executeNetworkBatch.mockResolvedValue(done({ status: "unverified", verified: false, unverified_rows: [1] }));
    open();
    await screen.findByTestId("batch-rows");
    fireEvent.click(applyButton());
    await screen.findByTestId("batch-done");
    expect(screen.getByText("network.batch.doneUnverified 1")).toBeInTheDocument();
    expect(screen.getByText("network.batch.unverifiedRows 2")).toBeInTheDocument();
  });

  it("cannot be applied while a row has an error: the error is shown in the row, and no token means no call", async () => {
    previewNetworkBatch.mockResolvedValue(plan({
      token: null, can_execute: false,
      rows: [row(0), row(1, { verdict: "error", changes: [], error: { code: "KEA_IP_OUTSIDE_SUBNET", params: { ip: "10.9.9.9" } } })] as BatchPreview["rows"],
      counts: { rows: 2, new: 1, change: 0, same: 0, error: 1, writes: 1 },
    }));
    open();
    await screen.findByTestId("batch-rows");
    expect(within(screen.getByTestId("batch-row-1")).getByText("errors.KEA_IP_OUTSIDE_SUBNET 10.9.9.9")).toBeInTheDocument();
    expect(screen.getByText("network.batch.errorsFirst")).toBeInTheDocument();
    expect(applyButton()).toBeDisabled();
    fireEvent.click(applyButton());
    expect(executeNetworkBatch).not.toHaveBeenCalled();
  });

  it("shows a block of the batch, with the rows it applies to, and keeps the button off", async () => {
    previewNetworkBatch.mockResolvedValue(plan({ can_execute: false, blocks: [{ code: "batch_duplicate_reservation", params: { ip: "192.0.2.50" }, rows: [1, 2] }] }));
    open();
    const blocks = await screen.findByTestId("batch-blocks");
    expect(within(blocks).getByTestId("batch-blocks-batch_duplicate_reservation")).toHaveTextContent("network.blocks.batch_duplicate_reservation");
    expect(within(blocks).getByTestId("batch-blocks-batch_duplicate_reservation")).toHaveTextContent("network.batch.rows 2, 3");
    expect(applyButton()).toBeDisabled();
  });

  it("sends nothing and asks for a request when the approval duty is on (the button says so)", async () => {
    approval.on = true;
    previewNetworkBatch.mockResolvedValue(plan());
    open();
    await screen.findByTestId("batch-rows");
    fireEvent.click(screen.getByRole("button", { name: "approvals.requestButton" }));
    await waitFor(() => expect(approval.asked).toBe(1));
    expect(executeNetworkBatch).not.toHaveBeenCalled();
    expect(screen.queryByTestId("batch-done")).not.toBeInTheDocument();
  });

  it("shows the refusal of a failed batch (taken back) and stays on the review so the person can check again", async () => {
    previewNetworkBatch.mockResolvedValue(plan());
    executeNetworkBatch.mockRejectedValue(Object.assign(new Error("x"), { code: "NETWORK_BATCH_ROLLED_BACK" }));
    open();
    await screen.findByTestId("batch-rows");
    fireEvent.click(applyButton());
    expect(await screen.findByTestId("batch-error")).toHaveTextContent("NETWORK_BATCH_ROLLED_BACK");
    expect(screen.queryByTestId("batch-done")).not.toBeInTheDocument();
    previewNetworkBatch.mockResolvedValue(plan());
    fireEvent.click(screen.getByRole("button", { name: "network.batch.restart" }));
    await waitFor(() => expect(previewNetworkBatch).toHaveBeenCalledTimes(2));
  });

  it("says how long to wait when the check is throttled, and has no table then", async () => {
    previewNetworkBatch.mockRejectedValue(Object.assign(new Error("x"), { code: "NETWORK_BATCH_THROTTLED", params: { wait: "4" } }));
    open();
    expect(await screen.findByText("network.batch.retryLater 4")).toBeInTheDocument();
    expect(screen.queryByTestId("batch-rows")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "network.batch.restart" })).toBeEnabled();
  });

  it("does not even ask the server for an empty batch or one over 100 rows", async () => {
    const rows = Array.from({ length: 101 }, () => ({ kind: "dns_host" as const, action: "add" as const, fields: {} }));
    render(<NetworkBatchModal hostId="h1" hostName={HOST} request={{ items: rows }} onClose={vi.fn()} onDone={vi.fn()} />);
    expect(await screen.findByTestId("batch-error")).toHaveTextContent("network.batch.invalid.too_many 100");
    expect(previewNetworkBatch).not.toHaveBeenCalled();
  });

  it("opens and closes through the harness, which is the only way to see the dialog until a package mounts it", async () => {
    previewNetworkBatch.mockResolvedValue(plan());
    render(<BatchHarness hostId="h1" hostName={HOST} />);
    expect(previewNetworkBatch).not.toHaveBeenCalled();
    fireEvent.click(screen.getByText("open batch"));
    await screen.findByTestId("batch-rows");
    expect(previewNetworkBatch).toHaveBeenCalledWith("h1", sampleBatch());
    fireEvent.click(screen.getByRole("button", { name: "common.cancel" }));
    await waitFor(() => expect(screen.queryByTestId("batch-rows")).not.toBeInTheDocument());
  });
});
