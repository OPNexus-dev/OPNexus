import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { inverseBatch } from "@/lib/networkBatch";
import { runMarked } from "@/lib/networkUndo";

// RV30 (audit 4): the result of a change names the history entry it wrote; "Undo" in the result passes it on, so the history marks the entry as taken back and
// "Undo this change" is not offered a second time (a second undo of a delete added the object twice).
const mock = vi.hoisted(() => ({ marker: [] as (string | undefined)[], fail: null as null | { reason: string }, next: 0 }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const api = {
    getNetworkTemplate: () => Promise.resolve({ hostname: { value: "", options: null } }),
    getNetworkItem: () => Promise.resolve({}),
    previewNetworkChange: (_h: string, body: { action: string }) => Promise.resolve({
      token: "n".repeat(64), can_execute: true, requires_acknowledgement: false, blocks: [], risks: [], warnings: [],
      changes: [body.action === "del" ? { field: "hostname", before: "nas", after: null } : { field: "hostname", before: null, after: "nas" }],
    }),
    executeNetworkChange: (_h: string, _c: unknown, _t: string, _a: boolean, _s: string[] | undefined, undoOf?: string) => {
      mock.marker.push(undoOf);
      if (mock.fail && undoOf) return Promise.reject(Object.assign(new Error("x"), { code: "NETWORK_UNDO_REFUSED", params: mock.fail }));
      mock.next += 1;
      return Promise.resolve({ status: "applied", uuid: `u${mock.next}`, verified: true, mismatches: [], backup_id: "b.xml", event_id: `ev${mock.next}` });
    },
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    me: () => Promise.resolve({ authenticated: true, permissions: [] }),
  };
  return { ...actual, api };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import { NetworkChangeModal } from "@/components/NetworkChangeModal";

beforeEach(() => { document.body.replaceChildren(); mock.marker = []; mock.fail = null; mock.next = 0; });

async function addAndApply() {
  render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_host" action="add" onClose={() => {}} onDone={() => {}} />);
  fireEvent.click(await screen.findByRole("button", { name: "network.change.toPreview" }));
  fireEvent.click(await screen.findByRole("button", { name: "network.change.apply" }));
  await screen.findByText("network.change.verified");
}

describe("Undo from the result dialog", () => {
  it("passes the history entry of the change just made, and the entry of the undo when that is taken back again", async () => {
    await addAndApply();
    expect(mock.marker).toEqual([undefined]);                      // the first change takes nothing back
    fireEvent.click(screen.getByRole("button", { name: "network.change.undo" }));
    fireEvent.click(await screen.findByRole("button", { name: "network.change.apply" }));
    await waitFor(() => expect(mock.marker).toHaveLength(2));
    expect(mock.marker[1]).toBe("ev1");                            // the delete takes back the add
    await screen.findByText("network.change.verified");
    fireEvent.click(screen.getByRole("button", { name: "network.change.undo" }));
    await screen.findByTestId("network-undo-banner");
    fireEvent.click(await screen.findByRole("button", { name: "network.change.toPreview" }));
    fireEvent.click(await screen.findByRole("button", { name: "network.change.apply" }));
    await waitFor(() => expect(mock.marker).toHaveLength(3));
    expect(mock.marker[2]).toBe("ev2");                            // the redo takes back the undo (the history knows how to count that)
  });

  it("still takes the change back when the server says the counter-change is not byte for byte the one it worked out (no marker then)", async () => {
    await addAndApply();
    mock.fail = { reason: "marker_mismatch" };
    fireEvent.click(screen.getByRole("button", { name: "network.change.undo" }));
    fireEvent.click(await screen.findByRole("button", { name: "network.change.apply" }));
    await waitFor(() => expect(mock.marker).toHaveLength(3));
    expect(mock.marker.slice(1)).toEqual(["ev1", undefined]);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("shows the refusal of a second undo (already_undone is not retried)", async () => {
    await addAndApply();
    mock.fail = { reason: "already_undone" };
    fireEvent.click(screen.getByRole("button", { name: "network.change.undo" }));
    fireEvent.click(await screen.findByRole("button", { name: "network.change.apply" }));
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(mock.marker).toEqual([undefined, "ev1"]);
  });
});

describe("runMarked", () => {
  const refusal = (reason: string) => Object.assign(new Error("x"), { code: "NETWORK_UNDO_REFUSED", params: { reason } });
  it("runs once without a marker", async () => {
    const run = vi.fn().mockResolvedValue("ok");
    expect(await runMarked(run)).toBe("ok");
    expect(run.mock.calls).toEqual([[]]);
  });
  it("retries without the marker for a mismatch or a bad marker, not for anything else", async () => {
    for (const reason of ["marker_mismatch", "bad_marker"]) {
      const run = vi.fn().mockRejectedValueOnce(refusal(reason)).mockResolvedValue("ok");
      expect(await runMarked(run, "e1")).toBe("ok");
      expect(run.mock.calls).toEqual([["e1"], []]);
    }
    const run = vi.fn().mockRejectedValue(refusal("already_undone"));
    await expect(runMarked(run, "e1")).rejects.toMatchObject({ params: { reason: "already_undone" } });
    expect(run).toHaveBeenCalledTimes(1);
  });
});

describe("inverseBatch", () => {
  const plan = { rows: [{ index: 0, kind: "dns_host", action: "add", uuid: null, changes: [], verdict: "new" }] } as never;
  const result = (event_id?: string) => ({ rows: [{ index: 0, kind: "dns_host", action: "add", uuid: "u1", verified: true, mismatches: [] }], created: { "0": "u1" }, event_id }) as never;
  it("names the history entry of the batch it takes back", () => {
    expect(inverseBatch(plan, result("evb"), "x")).toMatchObject({ source: "undo", undo_of: "evb" });
  });
  it("names none when the answer has none", () => {
    expect(inverseBatch(plan, result(), "x")).not.toHaveProperty("undo_of");
  });
});
