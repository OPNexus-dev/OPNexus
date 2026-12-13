import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// The change dialog opened from the history as the counter-change of an earlier change (1.44 Phase 2, P2-21): the form starts with the old values and the
// banner names the change it takes back; nothing is written until it is confirmed.
const mock = vi.hoisted(() => ({ executed: 0, previews: [] as unknown[], marker: [] as unknown[] }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const api = {
    getNetworkTemplate: () => Promise.resolve({ hostname: { value: "", options: null }, rr: { value: "A", options: null }, server: { value: "", options: null } }),
    getNetworkItem: () => Promise.resolve({ hostname: "host-a", server: "192.0.2.99" }),
    previewNetworkChange: (_h: string, body: unknown) => { mock.previews.push(body); return Promise.resolve({ token: "n".repeat(64), can_execute: true, requires_acknowledgement: false, blocks: [], risks: [], warnings: [], changes: [] }); },
    executeNetworkChange: (_h: string, _c: unknown, _t: string, _a: boolean, _s: string[] | undefined, undoOf?: string) => { mock.executed += 1; mock.marker.push(undoOf); return Promise.resolve({ status: "applied", uuid: "u1", verified: true, mismatches: [], backup_id: "b.xml" }); },
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    me: () => Promise.resolve({ authenticated: true, permissions: [] }),
  };
  return { ...actual, api };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import { NetworkChangeModal } from "@/components/NetworkChangeModal";

beforeEach(() => { document.body.replaceChildren(); mock.executed = 0; mock.previews = []; mock.marker = []; });

describe("NetworkChangeModal started from the history", () => {
  it("shows the banner of the history entry (not the 'last change' text) and the old values in the form, and writes nothing", async () => {
    render(
      <NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_host" action="set" uuid="u1" onClose={() => {}} onDone={() => {}}
        undoStart={{ change: { kind: "dns_host", action: "set", uuid: "u1", fields: { server: "192.0.2.10" } }, banner: "Counter-change to the change of 1 December" }} />,
    );
    expect(await screen.findByTestId("network-undo-banner")).toHaveTextContent("Counter-change to the change of 1 December");
    await waitFor(() => expect((screen.getByText("network.field.server").closest("div")!.querySelector("input") as HTMLInputElement).value).toBe("192.0.2.10"));
    expect(mock.executed).toBe(0);
    expect(mock.previews).toEqual([]);
  });

  it("a delete starts at the review of the delete (the preview is asked, nothing is written)", async () => {
    render(
      <NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_host" action="del" uuid="u9" onClose={() => {}} onDone={() => {}}
        undoStart={{ change: { kind: "dns_host", action: "del", uuid: "u9", fields: {} }, banner: "B" }} />,
    );
    await waitFor(() => expect(mock.previews).toEqual([{ kind: "dns_host", action: "del", uuid: "u9", fields: {} }]));
    expect(mock.executed).toBe(0);
    expect(screen.getByTestId("network-undo-banner")).toHaveTextContent("B");
  });

  it("sends the history entry it takes back with the execute (the server refuses a second undo of it), and a plain change sends none", async () => {
    const { unmount } = render(
      <NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_host" action="del" uuid="u9" onClose={() => {}} onDone={() => {}}
        undoStart={{ change: { kind: "dns_host", action: "del", uuid: "u9", fields: {} }, banner: "B", eventId: "11111111-1111-4111-8111-111111111111" }} />,
    );
    await waitFor(() => expect(mock.previews.length).toBe(1));
    fireEvent.click(await screen.findByText("network.change.apply"));
    await waitFor(() => expect(mock.executed).toBe(1));
    expect(mock.marker).toEqual(["11111111-1111-4111-8111-111111111111"]);
    unmount();
    document.body.replaceChildren();
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_host" action="del" uuid="u9" onClose={() => {}} onDone={() => {}} />);
    fireEvent.click(await screen.findByText("network.change.apply"));
    await waitFor(() => expect(mock.executed).toBe(2));
    expect(mock.marker).toEqual(["11111111-1111-4111-8111-111111111111", undefined]);
  });
  it("names the history entry only while the form still holds the counter-change: an edited value is another change, so no marker is sent (G4 fix)", async () => {
    const eventId = "22222222-2222-4222-8222-222222222222";
    const start = { change: { kind: "dns_host", action: "set", uuid: "u1", fields: { server: "192.0.2.10" } }, banner: "B", eventId } as const;
    const inputOf = () => screen.getByText("network.field.server").closest("div")!.querySelector("input") as HTMLInputElement;
    const { unmount } = render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_host" action="set" uuid="u1" onClose={() => {}} onDone={() => {}} undoStart={start} />);
    await waitFor(() => expect(inputOf().value).toBe("192.0.2.10"));
    fireEvent.click(screen.getByText("network.change.toPreview"));
    fireEvent.click(await screen.findByText("network.change.apply"));
    await waitFor(() => expect(mock.executed).toBe(1));
    expect(mock.marker).toEqual([eventId]);                                    // untouched: the entry is marked
    unmount();
    document.body.replaceChildren();
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_host" action="set" uuid="u1" onClose={() => {}} onDone={() => {}} undoStart={start} />);
    await waitFor(() => expect(inputOf().value).toBe("192.0.2.10"));
    fireEvent.change(inputOf(), { target: { value: "192.0.2.55" } });
    fireEvent.click(screen.getByText("network.change.toPreview"));
    fireEvent.click(await screen.findByText("network.change.apply"));
    await waitFor(() => expect(mock.executed).toBe(2));
    expect(mock.marker).toEqual([eventId, undefined]);                         // edited: nothing is claimed
  });
});
