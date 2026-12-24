import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import type { ClusterNetworkDrift } from "@/lib/api";

// F-K1 (live round K): on the comparison the sync itself empties the list of waiting rows. The comparison reads again as soon as the
// result is there, the banner has nothing left to show, and the result dialog must stay until the person closes it.
const drift = vi.hoisted(() => vi.fn());
const previewHaSync = vi.hoisted(() => vi.fn());
const executeHaSync = vi.hoisted(() => vi.fn());

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const api = {
    getNetworkDrift: () => drift(),
    previewHaSync: (...a: unknown[]) => previewHaSync(...a),
    executeHaSync: (...a: unknown[]) => executeHaSync(...a),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    me: () => Promise.resolve({ authenticated: true, permissions: [] }),
  };
  return { ...actual, api };
});
vi.mock("@/lib/usePermissions", () => ({ useHolds: () => true }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import { NetworkCompare } from "@/components/NetworkCompare";

const waiting: ClusterNetworkDrift = {
  name: "ha", hosts: ["fw-a", "fw-b"], compared: ["fw-a", "fw-b"], unreachable: [], host_ids: { "fw-a": "h1", "fw-b": "h2" },
  differences: [{ category: "dns_hosts", key: "app.example.com|A", status: "sync_pending", present_on: ["fw-a"], missing_from: ["fw-b"], signatures: { "fw-a": "x" }, sync_receivers: ["fw-b"] }],
};
const identical: ClusterNetworkDrift = { ...waiting, differences: [] };

const plan = {
  token: "t".repeat(64), item: "unbound", service: "unbound", host_id: "h1", host_name: "fw-a", receivers: ["fw-b"], ticked: ["dnsresolver"],
  pending: { readable: true, unlisted: [], areas: [{ item: "dnsresolver", pending: 1, overdue: 0, other: 0, more: 0, rows: [{ category: "dns_hosts", key: "app.example.com|A", status: "sync_pending" }] }] }, risks: [], warnings: [], blocks: [], requires_acknowledgement: false, can_execute: true,
};
const result = {
  status: "applied", item: "unbound", service: "unbound", receivers: ["fw-b"], partner_state: { "fw-b": "running" }, backup_ids: { "fw-b": "b.xml" }, verified: true, mismatches: [],
  effect: { arrived: true, remaining: [], remaining_count: 0, answers: [], reasons: [] },
};

beforeEach(() => {
  setViewport(1440);
  document.body.replaceChildren();
  drift.mockReset();
  previewHaSync.mockReset();
  executeHaSync.mockReset();
  previewHaSync.mockResolvedValue(plan);
  executeHaSync.mockResolvedValue(result);
});

describe("the result dialog of a sync started on the comparison (F-K1)", () => {
  it("stays open when the comparison reads again and nothing waits any more, until the person closes it", async () => {
    drift.mockResolvedValueOnce({ clusters: [waiting] }).mockResolvedValue({ clusters: [identical] });
    render(<NetworkCompare />);
    fireEvent.click(await screen.findByRole("button", { name: "hasync.syncNow" }));
    fireEvent.click(await screen.findByRole("button", { name: "hasync.apply" }));
    await screen.findByTestId("hasync-result");
    await waitFor(() => expect(drift).toHaveBeenCalledTimes(2));          // the comparison was read again by onDone
    await screen.findByText("network.compare.same");                       // and now says "identical": the banner has nothing to show
    expect(screen.queryByTestId("hasync-banner")).toBeNull();
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.getByTestId("hasync-result")).toBeInTheDocument();       // the dialog did not go with it
    fireEvent.click(screen.getAllByRole("button", { name: "common.close" })[0]);
    await waitFor(() => expect(screen.queryByTestId("hasync-dialog")).toBeNull());
  });
});
