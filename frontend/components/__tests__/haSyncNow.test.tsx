import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// 1.45 K3: the button "Copy configuration to partner now" and its dialog. The server's preview and result are mocked.
const held = vi.hoisted(() => ({ operate: true }));
const server = vi.hoisted(() => ({ plan: {} as Record<string, unknown>, result: {} as Record<string, unknown>, fail: null as null | Error }));
const previewHaSync = vi.hoisted(() => vi.fn());
const executeHaSync = vi.hoisted(() => vi.fn());
const role = vi.hoisted(() => ({ value: "source" as string, gate: null as Promise<void> | null }));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const api = {
    previewHaSync: (...a: unknown[]) => previewHaSync(...a),
    executeHaSync: (...a: unknown[]) => executeHaSync(...a),
    haSyncRole: async () => { if (role.gate) await role.gate; return { role: role.value, source_host: null }; },
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    me: () => Promise.resolve({ authenticated: true, permissions: [] }),
  };
  return { ...actual, api };
});
vi.mock("@/lib/usePermissions", () => ({ useHolds: () => held.operate }));
const toasts = vi.hoisted(() => [] as unknown[][]);
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: (...a: unknown[]) => { toasts.push(a); } }) }));

import { HaSyncNow } from "@/components/network/HaSyncNow";

const plan = (over: Record<string, unknown> = {}) => ({
  token: "t".repeat(64), item: "kea", service: "kea-dhcp", host_id: "h1", host_name: "fw-a", receivers: ["fw-b"], ticked: ["kea", "rules"],
  risks: [{ code: "hasync_partner_restarts", params: { service: "kea-dhcp", receivers: "fw-b" } }],
  warnings: [{ code: "hasync_copies_all", params: { items: "kea, rules" } }], blocks: [], requires_acknowledgement: true, can_execute: true, ...over,
});

beforeEach(() => {
  document.body.replaceChildren();
  held.operate = true;
  role.value = "source";
  role.gate = null;
  toasts.length = 0;
  previewHaSync.mockReset();
  executeHaSync.mockReset();
  previewHaSync.mockImplementation(() => Promise.resolve(server.plan));
  executeHaSync.mockImplementation(() => Promise.resolve(server.result));
  server.plan = plan();
  server.result = { status: "applied", item: "kea", service: "kea-dhcp", receivers: ["fw-b"], partner_state: { "fw-b": "running" }, backup_ids: { "fw-b": "b.xml" }, verified: true, mismatches: [] };
});

const open = async () => {
  render(<HaSyncNow hostId="h1" hostName="fw-a" />);
  fireEvent.click(await screen.findByRole("button", { name: "hasync.button" }));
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
    fireEvent.click(await screen.findByRole("button", { name: "hasync.button" }));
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

  it("the toast says 'copied' (success) only for a confirmed sync; an unconfirmed one gets the neutral 'not confirmed' text (RV15b M2)", async () => {
    await open();
    fireEvent.click(await screen.findByRole("checkbox"));
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("button", { name: "hasync.apply" }));
    await screen.findByTestId("hasync-result");
    expect(toasts).toEqual([["hasync.done", "success"]]);
  });

  it("an unconfirmed sync does not show the green toast", async () => {
    server.result = { ...server.result, status: "unverified", verified: false, partner_state: { "fw-b": "stopped" }, mismatches: ["still_different"] };
    await open();
    fireEvent.click(await screen.findByRole("checkbox"));
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("button", { name: "hasync.apply" }));
    await screen.findByTestId("hasync-result");
    expect(toasts).toEqual([["hasync.notVerified", "info"]]);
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

  it("does not say 'Kea runs on the partner' when the partner's Kea is switched off (RV18b F-4)", async () => {
    server.result = { ...(server.result as object), partner_state: { "fw-b": "disabled" } };      // verified: true, but the service is off by its own configuration
    await open();
    await screen.findByRole("button", { name: "hasync.apply" });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("button", { name: "hasync.apply" }));
    expect(await screen.findByText("hasync.verifiedOff")).toBeInTheDocument();
    expect(screen.queryByText("hasync.verified")).toBeNull();
  });

  it("still says 'Kea runs on the partner' when it runs (RV18b F-4)", async () => {
    await open();
    await screen.findByRole("button", { name: "hasync.apply" });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("button", { name: "hasync.apply" }));
    expect(await screen.findByText("hasync.verified")).toBeInTheDocument();
    expect(screen.queryByText("hasync.verifiedOff")).toBeNull();
  });

  it("a failed preview shows the error and offers no apply button", async () => {
    previewHaSync.mockImplementation(() => Promise.reject(new Error("boom")));
    render(<HaSyncNow hostId="h1" hostName="fw-a" />);
    fireEvent.click(await screen.findByRole("button", { name: "hasync.button" }));
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "hasync.apply" })).toBeNull();
  });
});

// 1.46 V3a: the same button and dialog for the second item, the DHCP relay (its own wording, its own item in the call)
describe("HaSyncNow for the DHCP relay", () => {
  const relayPlan = (over: Record<string, unknown> = {}) => plan({ item: "dhcrelay", service: "dhcrelay", ticked: ["dhcrelay"], warnings: [], risks: [{ code: "hasync_partner_restarts", params: { service: "dhcrelay", receivers: "fw-b" } }], ...over });
  const openRelay = async () => {
    render(<HaSyncNow hostId="h1" hostName="fw-a" item="dhcrelay" />);
    fireEvent.click(await screen.findByRole("button", { name: "hasync.relay.button" }));
    await screen.findByTestId("hasync-dialog");
  };

  it("uses its own texts, its own test id, and asks the server for the relay item", async () => {
    server.plan = relayPlan();
    render(<HaSyncNow hostId="h1" hostName="fw-a" item="dhcrelay" />);
    expect(await screen.findByTestId("hasync-now-dhcrelay")).toBeInTheDocument();
    expect(screen.queryByTestId("hasync-now")).toBeNull();
    // the explanation is a tooltip of the button now (1.47): it opens on keyboard focus and is the description of the button
    expect(screen.queryByRole("tooltip")).toBeNull();
    fireEvent.focus(await screen.findByRole("button", { name: "hasync.relay.button" }));
    expect(screen.getByRole("tooltip")).toHaveTextContent("hasync.relay.buttonHint");
    expect(await screen.findByRole("button", { name: "hasync.relay.button" })).toHaveAccessibleDescription("hasync.relay.buttonHint");
    fireEvent.click(await screen.findByRole("button", { name: "hasync.relay.button" }));
    const dialog = await screen.findByTestId("hasync-dialog");
    await waitFor(() => expect(dialog).toHaveTextContent("hasync.relay.intro"));
    expect(previewHaSync).toHaveBeenCalledWith("h1", "dhcrelay");
    expect(screen.getByText("hasync.relay.title")).toBeInTheDocument();
  });

  it("sends the relay item with the token and the risks on screen, and shows the result in the relay wording", async () => {
    server.plan = relayPlan();
    server.result = { ...(server.result as object), item: "dhcrelay", service: "dhcrelay" };
    await openRelay();
    await screen.findByRole("button", { name: "hasync.apply" });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("button", { name: "hasync.apply" }));
    const result = await screen.findByTestId("hasync-result");
    expect(executeHaSync).toHaveBeenCalledWith("h1", "dhcrelay", "t".repeat(64), true, ["hasync_partner_restarts"]);
    expect(result).toHaveTextContent("hasync.relay.partnerState");
    expect(result).toHaveTextContent("hasync.relay.verified");
  });

  it("says when the partner does not list a relay (the sync did not restart it) and no effect block claims a comparison that never happened (review 1.46 K1)", async () => {
    server.plan = relayPlan();
    server.result = { ...(server.result as object), item: "dhcrelay", status: "unverified", verified: false, partner_state: { "fw-b": "running" }, mismatches: ["dhcrelay_not_listed"], effect: null };
    await openRelay();
    await screen.findByRole("button", { name: "hasync.apply" });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("button", { name: "hasync.apply" }));
    const result = await screen.findByTestId("hasync-result");
    expect(screen.getByTestId("hasync-not-listed")).toHaveTextContent("hasync.relay.notListed");
    expect(result).not.toHaveTextContent("hasync.effect.unknown");
    expect(screen.queryByTestId("hasync-effect")).toBeNull();
  });

  it("says when the partner still has a relay that this firewall does not have, and the result is not the green 'the relays run' (H-fixes F-H1)", async () => {
    server.plan = relayPlan();
    server.result = { ...(server.result as object), item: "dhcrelay", status: "unverified", verified: false, partner_state: { "fw-b": "running" }, mismatches: ["dhcrelay_stale_on_partner"], effect: null };
    await openRelay();
    await screen.findByRole("button", { name: "hasync.apply" });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("button", { name: "hasync.apply" }));
    const result = await screen.findByTestId("hasync-result");
    expect(screen.getByTestId("hasync-stale-on-partner")).toHaveTextContent("hasync.relay.staleOnPartner");
    expect(result).toHaveTextContent("hasync.relay.notVerified");
    expect(result).not.toHaveTextContent("hasync.relay.verified");
    expect(screen.queryByTestId("hasync-not-listed")).toBeNull();
  });

  it("says that the process of a relay that is only switched off here may still run on the partner, and the result is not green (edge points F-J3)", async () => {
    server.plan = relayPlan();
    server.result = { ...(server.result as object), item: "dhcrelay", status: "unverified", verified: false, partner_state: { "fw-b": "disabled" }, mismatches: ["dhcrelay_process_may_run"], effect: null };
    await openRelay();
    await screen.findByRole("button", { name: "hasync.apply" });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("button", { name: "hasync.apply" }));
    const result = await screen.findByTestId("hasync-result");
    expect(screen.getByTestId("hasync-process-may-run")).toHaveTextContent("hasync.relay.processMayRun");
    expect(result).toHaveTextContent("hasync.relay.notVerified");
    expect(result).not.toHaveTextContent("hasync.relay.verified");
    expect(screen.queryByTestId("hasync-stale-on-partner")).toBeNull();
  });

  it("says that the names were not asked of a dnsmasq on another port, and what the result rests on (edge points F-I2)", async () => {
    server.plan = relayPlan({ item: "dnsmasq", service: "dnsmasq" });
    server.result = { ...(server.result as object), item: "dnsmasq", status: "applied", verified: true, partner_state: { "fw-b": "running" }, mismatches: [],
      effect: { arrived: true, remaining: [], remaining_count: 0, left_on_partner: 0, answers: [], reasons: [], not_asked: [{ host: "fw-b", reason: "port" }] } };
    render(<HaSyncNow hostId="h1" hostName="fw-a" item="dnsmasq" />);
    fireEvent.click(await screen.findByRole("button", { name: "hasync.dnsmasq.button" }));
    await screen.findByRole("button", { name: "hasync.apply" });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("button", { name: "hasync.apply" }));
    await screen.findByTestId("hasync-result");
    expect(screen.getByTestId("hasync-effect-not-asked")).toHaveTextContent("hasync.effect.notAsked.port");
    expect(screen.getByTestId("hasync-effect")).toHaveTextContent("hasync.effect.arrived");
  });

  it("tells in the preview of the dnsmasq sync that the IDs of the DHCP ranges change on the partner and the content does not (edge points F-J6)", async () => {
    server.plan = relayPlan({ item: "dnsmasq", service: "dnsmasq" });
    render(<HaSyncNow hostId="h1" hostName="fw-a" item="dnsmasq" />);
    fireEvent.click(await screen.findByRole("button", { name: "hasync.dnsmasq.button" }));
    expect(await screen.findByTestId("hasync-range-ids")).toHaveTextContent("hasync.dnsmasq.rangeIds");
  });

  it("does not say that in the preview of the other items", async () => {
    server.plan = relayPlan();
    await openRelay();
    await screen.findByRole("button", { name: "hasync.apply" });
    expect(screen.queryByTestId("hasync-range-ids")).toBeNull();
  });

  it("says what to do when this firewall has no entry left and the partner keeps its last ones (dnsmasq, H-fixes F-I1)", async () => {
    server.plan = relayPlan({ item: "dnsmasq", service: "dnsmasq" });
    server.result = { ...(server.result as object), item: "dnsmasq", status: "unverified", verified: false, partner_state: { "fw-b": "running" }, mismatches: ["sync_not_arrived", "last_entries_on_partner"],
      effect: { arrived: false, remaining: [], remaining_count: 1, left_on_partner: 1, answers: [], reasons: ["still_different"] } };
    render(<HaSyncNow hostId="h1" hostName="fw-a" item="dnsmasq" />);
    fireEvent.click(await screen.findByRole("button", { name: "hasync.dnsmasq.button" }));
    await screen.findByRole("button", { name: "hasync.apply" });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("button", { name: "hasync.apply" }));
    await screen.findByTestId("hasync-result");
    expect(screen.getByTestId("hasync-last-entries")).toHaveTextContent("hasync.lastEntries");
    expect(screen.getByTestId("hasync-result")).toHaveTextContent("hasync.effect.notArrived");
  });

  it("says when a relay of the partner did not come back, in the relay wording", async () => {
    server.plan = relayPlan();
    server.result = { ...(server.result as object), item: "dhcrelay", status: "unverified", verified: false, partner_state: { "fw-b": "stopped" }, mismatches: ["dhcrelay_stopped:fw-b"] };
    await openRelay();
    await screen.findByRole("button", { name: "hasync.apply" });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("button", { name: "hasync.apply" }));
    expect(await screen.findByText("hasync.relay.notVerified")).toBeInTheDocument();
    expect(screen.getByTestId("hasync-result")).toHaveTextContent("hasync.relay.mismatch");
    expect(screen.getByTestId("hasync-result")).not.toHaveTextContent("hasync.mismatch");
  });

  it("shows the relay wording of a block: not the source, nobody receives, no relay to copy", async () => {
    server.plan = relayPlan({ receivers: [], blocks: [{ code: "hasync_not_source", params: { role: "receiver", source: "fw-b", item: "dhcrelay" } }], risks: [], can_execute: false, requires_acknowledgement: false });
    await openRelay();
    expect(await screen.findByText("network.blocks.hasync_not_source_receiver_relay")).toBeInTheDocument();
    expect(screen.queryByText("network.blocks.hasync_not_source_receiver")).toBeNull();
  });

  it("the Kea button is untouched: its texts and its item stay what they were", async () => {
    await open();
    expect(screen.getByTestId("hasync-now")).toBeInTheDocument();
    expect(previewHaSync).toHaveBeenCalledWith("h1", "kea");
    expect(screen.getByTestId("hasync-dialog")).not.toHaveTextContent("hasync.relay");
  });
});


describe("RV30: what the dialog leads with, and where the button is", () => {
  it("RV33: no button while the role is still being read (it flashed on the receiver), then the button on the source", async () => {
    let release = () => {};
    role.gate = new Promise<void>((resolve) => { release = resolve; });
    render(<HaSyncNow hostId="h1" hostName="fw-a" />);
    expect(screen.queryByTestId("hasync-now")).toBeNull();
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.queryByTestId("hasync-now")).toBeNull();            // still no answer: still no button
    release();
    expect(await screen.findByTestId("hasync-now")).toBeInTheDocument();
  });

  it("the button is gone on the receiver and on a firewall without that sync (it could only say cannot)", async () => {
    role.value = "receiver";
    render(<HaSyncNow hostId="h1" hostName="fw-a" />);
    await waitFor(() => expect(screen.queryByTestId("hasync-now")).toBeNull());
  });

  it("with nothing waiting the dialog says so first and the copy is a secondary 'copy anyway'", async () => {
    server.plan = plan({ pending: { readable: true, unlisted: [], areas: [] } });
    render(<HaSyncNow hostId="h1" hostName="fw-a" />);
    fireEvent.click(await screen.findByRole("button", { name: "hasync.button" }));
    expect(await screen.findByTestId("hasync-matches")).toHaveTextContent("hasync.matches");
    expect(screen.getByRole("button", { name: "hasync.applyAnyway" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "hasync.apply" })).toBeNull();
  });

  it("with something waiting there is no 'nothing waiting' headline and the copy is the main action", async () => {
    server.plan = plan({ pending: { readable: true, unlisted: [], areas: [{ item: "kea", pending: 1, overdue: 0, other: 0, more: 0, rows: [{ category: "kea_subnets", key: "192.0.2.0/24", status: "sync_pending" }] }] } });
    render(<HaSyncNow hostId="h1" hostName="fw-a" />);
    fireEvent.click(await screen.findByRole("button", { name: "hasync.button" }));
    expect(await screen.findByRole("button", { name: "hasync.apply" })).toBeInTheDocument();
    expect(screen.queryByTestId("hasync-matches")).toBeNull();
  });

  it("the relays are not compared: the dialog says that instead of 'nothing waiting'", async () => {
    server.plan = plan({ item: "dhcrelay", service: "dhcrelay", pending: { readable: true, unlisted: [], areas: [] } });
    render(<HaSyncNow hostId="h1" hostName="fw-a" item="dhcrelay" />);
    fireEvent.click(await screen.findByRole("button", { name: "hasync.relay.button" }));
    expect(await screen.findByTestId("hasync-relay-not-compared")).toHaveTextContent("hasync.pending.relayNotCompared");
    expect(screen.queryByTestId("hasync-matches")).toBeNull();
    expect(screen.queryByText("hasync.pending.none")).toBeNull();
  });
});
