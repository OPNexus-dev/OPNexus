import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// 1.46: saving on the sync source starts no sync, so the result of a change says that the partner does not have it yet (answer field `ha_sync`).
const result = vi.hoisted(() => ({ current: {} as Record<string, unknown> }));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const api = {
    getNetworkTemplate: () => Promise.resolve({}),
    getNetworkItem: () => Promise.resolve({ hostname: "app", domain: "example.com", server: "192.0.2.10" }),
    previewNetworkChange: () => Promise.resolve({ token: "n".repeat(64), can_execute: true, requires_acknowledgement: false, blocks: [], risks: [], warnings: [], changes: [{ field: "server", before: "192.0.2.10", after: null }], ha_sync: { role: "source", source_host: null } }),
    executeNetworkChange: () => Promise.resolve({ status: "applied", uuid: "u1", verified: true, mismatches: [], backup_id: "b1.xml", ...result.current }),
    previewHaSync: () => Promise.resolve({ token: "t".repeat(64), item: "unbound", service: "unbound", host_id: "h1", host_name: "fw-a", receivers: ["fw-b"], ticked: ["dnsresolver"], risks: [], warnings: [], blocks: [], requires_acknowledgement: false, can_execute: true }),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    me: () => Promise.resolve({ authenticated: true, permissions: [] }),
  };
  return { ...actual, api };
});
vi.mock("@/lib/usePermissions", () => ({ useHolds: () => true }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import { NetworkChangeModal } from "@/components/NetworkChangeModal";

async function applyDelete() {
  render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_host" action="del" uuid="u1" onClose={() => {}} onDone={() => {}} />);
  fireEvent.click(await screen.findByRole("button", { name: "network.change.apply" }));
  await screen.findByText("network.change.verified");
}

beforeEach(() => {
  document.body.replaceChildren();
  result.current = {};
});

describe("the result of a change on the sync source", () => {
  it("says that the partner does not have the change yet and offers the sync", async () => {
    result.current = { ha_sync: [{ item: "unbound", receivers: ["fw-b"] }] };
    await applyDelete();
    const note = screen.getByTestId("hasync-notice");
    expect(note).toHaveTextContent("hasync.notice.title");
    fireEvent.click(screen.getByRole("button", { name: "hasync.syncNow" }));
    await screen.findByTestId("hasync-dialog");
  });

  it("says nothing when the answer has no hint (a firewall that is no source, or the answer of an older server)", async () => {
    result.current = { ha_sync: null };
    await applyDelete();
    expect(screen.queryByTestId("hasync-notice")).toBeNull();
  });
});
