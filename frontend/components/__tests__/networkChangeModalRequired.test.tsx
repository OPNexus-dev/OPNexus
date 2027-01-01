import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// RV33 (RV32a F-8): a field the firewall requires (the description of a Kea option) is marked, and the preview waits for it instead of answering 422 "Invalid field".
const calls = vi.hoisted(() => ({ previews: [] as { kind: string; fields: Record<string, string> }[] }));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const api = {
    getNetworkTemplate: () => Promise.resolve({
      code: { value: "3", options: [{ value: "3", label: "routers" }] }, encoding: { value: "ip", options: [{ value: "ip", label: "ip" }] },
      data: { value: "", options: null }, force: { value: "0", options: null }, match_code: { value: "", options: [{ value: "", label: "" }] },
      match_encoding: { value: "", options: [{ value: "", label: "" }] }, match_data: { value: "", options: null }, description: { value: "", options: null },
    }),
    getNetworkItem: () => Promise.resolve({}),
    previewNetworkChange: (_h: string, body: { kind: string; fields: Record<string, string> }) =>
      Promise.resolve(calls.previews.push(body)).then(() => ({ token: "n".repeat(64), can_execute: true, requires_acknowledgement: false, blocks: [], risks: [], warnings: [], changes: [{ field: "description", before: null, after: "x" }] })),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    me: () => Promise.resolve({ authenticated: true, permissions: [] }),
  };
  return { ...actual, api };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import { NetworkChangeModal } from "@/components/NetworkChangeModal";
import { networkFormReady } from "@/test/networkDialog";

beforeEach(() => { document.body.replaceChildren(); calls.previews = []; });

describe("a required field of the change dialog", () => {
  it("is starred, holds the preview back while empty and lets it go when filled in", async () => {
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="kea_option" action="add" onClose={() => {}} onDone={() => {}} />);
    const preview = await networkFormReady();
    expect(screen.getByText("network.field.description *")).toBeInTheDocument();
    expect(preview).toBeDisabled();
    expect(screen.getByTestId("network-required-note")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("network.field.description *"), { target: { value: "  " } });
    expect(preview).toBeDisabled();
    fireEvent.change(screen.getByLabelText("network.field.description *"), { target: { value: "Router option" } });
    expect(preview).toBeEnabled();
    expect(screen.queryByTestId("network-required-note")).not.toBeInTheDocument();
    fireEvent.click(preview);
    await screen.findByRole("button", { name: "network.change.apply" });
    expect(calls.previews[0].fields.description).toBe("Router option");
  });
});
