import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// 1.45 K3: the button "Copy configuration to partner now" and its dialog. The server's preview and result are mocked.
const held = vi.hoisted(() => ({ operate: true }));
const server = vi.hoisted(() => ({ plan: {} as Record<string, unknown>, result: {} as Record<string, unknown>, fail: null as null | Error }));
const previewHaSync = vi.hoisted(() => vi.fn());
const executeHaSync = vi.hoisted(() => vi.fn());

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const api = {
    previewHaSync: (...a: unknown[]) => previewHaSync(...a),
    executeHaSync: (...a: unknown[]) => executeHaSync(...a),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    me: () => Promise.resolve({ authenticated: true, permissions: [] }),
  };
  return { ...actual, api };
});
vi.mock("@/lib/usePermissions", () => ({ useHolds: () => held.operate }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import { HaSyncNow } from "@/components/network/HaSyncNow";

const plan = (over: Record<string, unknown> = {}) => ({
  token: "t".repeat(64), item: "kea", service: "kea-dhcp", host_id: "h1", host_name: "fw-a", receivers: ["fw-b"], ticked: ["kea", "rules"],
  risks: [{ code: "hasync_partner_restarts", params: { service: "kea-dhcp", receivers: "fw-b" } }],
  warnings: [{ code: "hasync_copies_all", params: { items: "kea, rules" } }], blocks: [], requires_acknowledgement: true, can_execute: true, ...over,
});

beforeEach(() => {
  document.body.replaceChildren();
  held.operate = true;
  previewHaSync.mockReset();
  executeHaSync.mockReset();
  previewHaSync.mockImplementation(() => Promise.resolve(server.plan));
  executeHaSync.mockImplementation(() => Promise.resolve(server.result));
  server.plan = plan();
  server.result = { status: "applied", item: "kea", service: "kea-dhcp", receivers: ["fw-b"], partner_state: { "fw-b": "running" }, backup_ids: { "fw-b": "b.xml" }, verified: true, mismatches: [] };
});

const open = async () => {
  render(<HaSyncNow hostId="h1" hostName="fw-a" />);
  fireEvent.click(screen.getByRole("button", { name: "hasync.button" }));
  await screen.findByTestId("hasync-dialog");
};

describe("HaSyncNow", () => {
  it("shows nothing for a role that may not operate and nothing on a read-only page", () => {
    held.operate = false;
    const first = render(<HaSyncNow hostId="h1" hostName="fw-a" />);
    expect(screen.queryByTestId("hasync-now")).toBeNull();
    first.unmount();
    held.operate = true;
    render(<HaSyncNow hostId="h1" hostName="fw-a" readOnly />);
    expect(screen.queryByTestId("hasync-now")).toBeNull();
  });

  it("reads the preview only when the dialog opens and says what is copied and restarted", async () => {
    render(<HaSyncNow hostId="h1" hostName="fw-a" />);
    expect(previewHaSync).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "hasync.button" }));
    const dialog = await screen.findByTestId("hasync-dialog");
    await waitFor(() => expect(dialog).toHaveTextContent("network.risks.hasync_partner_restarts"));
    expect(previewHaSync).toHaveBeenCalledWith("h1", "kea");
    expect(dialog).toHaveTextContent("network.warnings.hasync_copies_all");
    expect(dialog).toHaveTextContent("hasync.backupNote");
  });

  it("needs the tick and the firewall's name, then sends the token and the risks that were on screen", async () => {
    await open();
    const apply = await screen.findByRole("button", { name: "hasync.apply" });
    expect(apply).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox"));
    expect(apply).toBeDisabled();
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
    expect(apply).toBeEnabled();
    fireEvent.click(apply);
    await screen.findByTestId("hasync-result");
    expect(executeHaSync).toHaveBeenCalledWith("h1", "kea", "t".repeat(64), true, ["hasync_partner_restarts"]);
    expect(screen.getByTestId("hasync-result")).toHaveTextContent("hasync.partnerState");
    expect(screen.getByTestId("hasync-result")).toHaveTextContent("hasync.verified");
  });

  it("a blocked preview shows the reason, no half sentence and no way to confirm (not the source: no partner, nobody receives)", async () => {
    server.plan = plan({ receivers: [], blocks: [{ code: "hasync_not_source", params: { role: "none", source: "" } }], risks: [], warnings: [], can_execute: false, requires_acknowledgement: false });
    await open();
    const cannot = await screen.findByTestId("hasync-cannot");
    expect(cannot).toHaveTextContent("hasync.cannot");
    expect(screen.getByText("network.blocks.hasync_not_source")).toBeInTheDocument();
    const all = screen.getByTestId("hasync-dialog");
    expect(all).not.toHaveTextContent("hasync.intro");
    expect(all).not.toHaveTextContent("hasync.backupNote");
    expect(screen.queryByRole("button", { name: "hasync.apply" })).toBeNull();
    expect(screen.queryByRole("checkbox")).toBeNull();
    expect(screen.queryByRole("textbox")).toBeNull();
    expect(within(cannot).getByRole("button", { name: "common.close" })).toBeInTheDocument();
  });

  it("names the source when this firewall receives the sync, and says so when the role could not be read", async () => {
    server.plan = plan({ receivers: [], blocks: [{ code: "hasync_not_source", params: { role: "receiver", source: "fw-b" } }], risks: [], warnings: [], can_execute: false, requires_acknowledgement: false });
    await open();
    expect(await screen.findByText("network.blocks.hasync_not_source_receiver")).toBeInTheDocument();
  });

  it("says so when the role could not be read", async () => {
    server.plan = plan({ receivers: [], blocks: [{ code: "hasync_not_source", params: { role: "unknown", source: "" } }], risks: [], warnings: [], can_execute: false, requires_acknowledgement: false });
    await open();
    expect(await screen.findByText("network.blocks.hasync_not_source_unknown")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "hasync.apply" })).toBeNull();
  });

  it("says when the partner's Kea did not come back", async () => {
    server.result = { ...(server.result as object), status: "unverified", verified: false, partner_state: { "fw-b": "stopped" }, mismatches: ["kea_stopped:fw-b"] };
    await open();
    await screen.findByRole("button", { name: "hasync.apply" });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("button", { name: "hasync.apply" }));
    expect(await screen.findByText("hasync.notVerified")).toBeInTheDocument();
    expect(screen.getByTestId("hasync-result")).toHaveTextContent("hasync.mismatch");
  });

  it("a failed preview shows the error and offers no apply button", async () => {
    previewHaSync.mockImplementation(() => Promise.reject(new Error("boom")));
    render(<HaSyncNow hostId="h1" hostName="fw-a" />);
    fireEvent.click(screen.getByRole("button", { name: "hasync.button" }));
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "hasync.apply" })).toBeNull();
  });
});
