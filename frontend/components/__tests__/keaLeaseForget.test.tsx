import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// 1.46 K6: the dialog "Forget lease". The server's preview and result are mocked; nothing here knows a MAC address (the preview has none).
const server = vi.hoisted(() => ({ plan: {} as Record<string, unknown>, result: {} as Record<string, unknown> }));
const previewKeaLeaseDelete = vi.hoisted(() => vi.fn());
const executeKeaLeaseDelete = vi.hoisted(() => vi.fn());

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const api = {
    previewKeaLeaseDelete: (...a: unknown[]) => previewKeaLeaseDelete(...a),
    executeKeaLeaseDelete: (...a: unknown[]) => executeKeaLeaseDelete(...a),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    me: () => Promise.resolve({ authenticated: true, permissions: [] }),
  };
  return { ...actual, api };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import { KeaLeaseForget } from "@/components/network/KeaLeaseForget";

const plan = (over: Record<string, unknown> = {}) => ({
  token: "t".repeat(64), host_id: "h1", host_name: "fw-a", address: "192.0.2.10", interface: "LAN", subnet: "192.0.2.0/24", kind: "dynamic",
  risks: [{ code: "kea_lease_delete", params: {} }], warnings: [], blocks: [], requires_acknowledgement: true, can_execute: true, ...over,
});

beforeEach(() => {
  document.body.replaceChildren();
  previewKeaLeaseDelete.mockReset();
  executeKeaLeaseDelete.mockReset();
  previewKeaLeaseDelete.mockImplementation(() => Promise.resolve(server.plan));
  executeKeaLeaseDelete.mockImplementation(() => Promise.resolve(server.result));
  server.plan = plan();
  server.result = { status: "applied", address: "192.0.2.10", verified: true, mismatches: [] };
});

const open = (over: { onDone?: () => void } = {}) => render(<KeaLeaseForget hostId="h1" hostName="fw-a" address="192.0.2.10" onClose={() => {}} {...over} />);

describe("KeaLeaseForget", () => {
  it("asks for the preview of exactly the lease that was chosen, and says that it cannot be undone", async () => {
    open();
    const dialog = await screen.findByTestId("lease-forget-dialog");
    await waitFor(() => expect(dialog).toHaveTextContent("network.risks.kea_lease_delete"));
    expect(previewKeaLeaseDelete).toHaveBeenCalledTimes(1);
    expect(previewKeaLeaseDelete).toHaveBeenCalledWith("h1", "192.0.2.10");
    expect(dialog).toHaveTextContent("leaseDelete.ack");
  });

  it("shows the pair as a risk that is confirmed with the others (the codes on screen are the codes sent)", async () => {
    server.plan = plan({ risks: [{ code: "kea_lease_delete", params: {} }, { code: "kea_lease_delete_ha", params: { partner: "fw-b" } }] });
    open();
    const dialog = await screen.findByTestId("lease-forget-dialog");
    await waitFor(() => expect(dialog).toHaveTextContent("network.risks.kea_lease_delete_ha"));
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("button", { name: "leaseDelete.apply" }));
    await screen.findByTestId("lease-forget-result");
    expect(executeKeaLeaseDelete).toHaveBeenCalledWith("h1", "192.0.2.10", "t".repeat(64), true, ["kea_lease_delete", "kea_lease_delete_ha"]);
  });

  it("needs the tick AND the typed firewall name every time, then sends the token and the risks that were on screen", async () => {
    open();
    const apply = await screen.findByRole("button", { name: "leaseDelete.apply" });
    expect(apply).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox"));
    expect(apply).toBeDisabled();                                   // the name is still missing
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-b" } });
    expect(apply).toBeDisabled();                                   // the wrong name
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
    expect(apply).toBeEnabled();
    fireEvent.click(apply);
    await screen.findByTestId("lease-forget-result");
    expect(executeKeaLeaseDelete).toHaveBeenCalledWith("h1", "192.0.2.10", "t".repeat(64), true, ["kea_lease_delete"]);
    expect(screen.getByTestId("lease-forget-result")).toHaveTextContent("leaseDelete.verified");
  });

  it("asks for the confirmation even when the server marks no risk (a forgotten lease is never undone silently)", async () => {
    server.plan = plan({ risks: [], requires_acknowledgement: false });
    open();
    const apply = await screen.findByRole("button", { name: "leaseDelete.apply" });
    expect(apply).toBeDisabled();
  });

  it("shows the reason of a block, and no tick, no name field and no apply button", async () => {
    server.plan = plan({ risks: [], warnings: [], blocks: [{ code: "kea_lease_not_found", params: {} }], can_execute: false, requires_acknowledgement: false });
    open();
    const cannot = await screen.findByTestId("lease-forget-cannot");
    expect(cannot).toHaveTextContent("leaseDelete.cannot");
    expect(screen.getByText("network.blocks.kea_lease_not_found")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "leaseDelete.apply" })).toBeNull();
    expect(screen.queryByRole("checkbox")).toBeNull();
    expect(screen.queryByRole("textbox")).toBeNull();
  });

  it("warns about the own access: the risk of the lease of the address OPNexus uses is on screen", async () => {
    server.plan = plan({ risks: [{ code: "kea_lease_delete", params: {} }, { code: "dhcp_opnexus_address", params: { address: "192.0.2.10" } }] });
    open();
    const dialog = await screen.findByTestId("lease-forget-dialog");
    await waitFor(() => expect(dialog).toHaveTextContent("network.risks.dhcp_opnexus_address"));
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("button", { name: "leaseDelete.apply" }));
    await screen.findByTestId("lease-forget-result");
    expect(executeKeaLeaseDelete).toHaveBeenCalledWith("h1", "192.0.2.10", "t".repeat(64), true, ["kea_lease_delete", "dhcp_opnexus_address"]);
  });

  it("says when the lease is still in the table afterwards, and tells the page to read the table again when it is gone", async () => {
    server.result = { status: "unverified", address: "192.0.2.10", verified: false, mismatches: ["still_present"] };
    const onDone = vi.fn();
    open({ onDone });
    await screen.findByRole("button", { name: "leaseDelete.apply" });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("button", { name: "leaseDelete.apply" }));
    expect(await screen.findByText("leaseDelete.notVerified")).toBeInTheDocument();
    expect(onDone).toHaveBeenCalledTimes(1);
  });

  const forgetHere = async () => {
    await screen.findByRole("button", { name: "leaseDelete.apply" });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("button", { name: "leaseDelete.apply" }));
    await screen.findByTestId("lease-forget-result");
  };

  it("when the partner still has the lease: says so, is not 'verified', and the button opens the same dialog on the partner for the same address", async () => {
    server.result = { status: "unverified", address: "192.0.2.10", verified: false, mismatches: ["partner_still_has"], partner: { host_id: "h2", host_name: "fw-b", state: "still_has" } };
    open();
    await forgetHere();
    const result = screen.getByTestId("lease-forget-result");
    expect(result).toHaveTextContent("leaseDelete.localOnly");
    expect(result).toHaveTextContent("leaseDelete.partnerStillHas");
    expect(result).not.toHaveTextContent("leaseDelete.verified");
    previewKeaLeaseDelete.mockClear();
    fireEvent.click(screen.getByRole("button", { name: "leaseDelete.forgetOnPartner" }));
    await waitFor(() => expect(previewKeaLeaseDelete).toHaveBeenCalledTimes(1));
    expect(previewKeaLeaseDelete).toHaveBeenCalledWith("h2", "192.0.2.10");      // its own preview, nothing is deleted by the click
    expect(executeKeaLeaseDelete).toHaveBeenCalledTimes(1);                      // only the first deletion so far
    const dialog = await screen.findByTestId("lease-forget-dialog");
    expect(dialog).toHaveTextContent("leaseDelete.intro");                        // the confirmation (tick and typed name of the partner) starts from zero
    expect(screen.getByRole("button", { name: "leaseDelete.apply" })).toBeDisabled();
  });

  it("the second deletion is its own call for the partner with the typed name of the partner", async () => {
    server.result = { status: "unverified", address: "192.0.2.10", verified: false, mismatches: ["partner_still_has"], partner: { host_id: "h2", host_name: "fw-b", state: "still_has" } };
    open();
    await forgetHere();
    fireEvent.click(screen.getByRole("button", { name: "leaseDelete.forgetOnPartner" }));
    await waitFor(() => expect(screen.getByRole("textbox")).toBeInTheDocument());
    server.result = { status: "applied", address: "192.0.2.10", verified: true, mismatches: [], partner: { host_id: "h1", host_name: "fw-a", state: "clear" } };
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
    expect(screen.getByRole("button", { name: "leaseDelete.apply" })).toBeDisabled();      // the name of the first firewall is not enough
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-b" } });
    fireEvent.click(screen.getByRole("button", { name: "leaseDelete.apply" }));
    await waitFor(() => expect(executeKeaLeaseDelete).toHaveBeenCalledTimes(2));
    expect(executeKeaLeaseDelete).toHaveBeenLastCalledWith("h2", "192.0.2.10", "t".repeat(64), true, ["kea_lease_delete"]);
    expect(await screen.findByText("leaseDelete.verified")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "leaseDelete.forgetOnPartner" })).toBeNull();      // both are done: no button
  });

  it("a partner that holds the address for another device is said, is not 'verified' and gets no second deletion (review 1.46 K6)", async () => {
    server.result = { status: "unverified", address: "192.0.2.10", verified: false, mismatches: ["partner_other_device"], partner: { host_id: "h2", host_name: "fw-b", state: "other_device" } };
    open();
    await forgetHere();
    const result = screen.getByTestId("lease-forget-result");
    expect(result).toHaveTextContent("leaseDelete.otherDevice");      // not "forgotten here, not yet on the partner" and not "the lease is still in the table" (live test H, F-H3)
    expect(result).not.toHaveTextContent("leaseDelete.localOnly");
    expect(result).not.toHaveTextContent("leaseDelete.notVerified");
    expect(screen.getByTestId("lease-forget-partner-other")).toHaveTextContent("leaseDelete.partnerOtherDevice");
    expect(result).not.toHaveTextContent("leaseDelete.verified");
    expect(screen.queryByRole("button", { name: "leaseDelete.forgetOnPartner" })).toBeNull();
  });

  it("a partner that could not be checked is said, with no button; a pair without a known partner says that", async () => {
    server.result = { status: "unverified", address: "192.0.2.10", verified: false, mismatches: ["partner_not_checked"], partner: { host_id: "h2", host_name: "fw-b", state: "not_checked" } };
    const first = open();
    await forgetHere();
    expect(screen.getByTestId("lease-forget-result")).toHaveTextContent("leaseDelete.partnerNotChecked");
    expect(screen.getByTestId("lease-forget-result")).toHaveTextContent("leaseDelete.localNotChecked");      // not "not yet on the partner": nobody looked
    expect(screen.getByTestId("lease-forget-result")).not.toHaveTextContent("leaseDelete.localOnly");
    expect(screen.getByTestId("lease-forget-result")).not.toHaveTextContent("leaseDelete.verified");
    expect(screen.queryByRole("button", { name: "leaseDelete.forgetOnPartner" })).toBeNull();
    first.unmount();
    server.result = { status: "unverified", address: "192.0.2.10", verified: false, mismatches: ["partner_not_checked"], partner: null };
    open();
    await forgetHere();
    expect(screen.getByTestId("lease-forget-result")).toHaveTextContent("leaseDelete.partnerUnknown");
  });

  it("a plain success shows no partner note and no button", async () => {
    open();
    await forgetHere();
    expect(screen.queryByTestId("lease-forget-partner")).toBeNull();
    expect(screen.queryByRole("button", { name: "leaseDelete.forgetOnPartner" })).toBeNull();
  });

  it("a failed preview shows the error and offers no apply button", async () => {
    previewKeaLeaseDelete.mockImplementation(() => Promise.reject(new Error("boom")));
    open();
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "leaseDelete.apply" })).toBeNull();
  });

  it("a refused apply shows the error and does not claim success", async () => {
    executeKeaLeaseDelete.mockImplementation(() => Promise.reject(new Error("refused")));
    open();
    await screen.findByRole("button", { name: "leaseDelete.apply" });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("button", { name: "leaseDelete.apply" }));
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(screen.queryByTestId("lease-forget-result")).toBeNull();
  });
});
