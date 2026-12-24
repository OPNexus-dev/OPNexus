import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// RV29: after an add on one firewall of a pair, the result checks whether the entry exists on the partner BEFORE it offers "Transfer to ...",
// the dialog that a transfer opens never offers the way back, and its preview says when the entry is there already.
const state = vi.hoisted(() => ({
  verdicts: {} as Record<string, unknown>,
  checked: [] as { id: string; kind: string; fields: Record<string, string> }[],
  fail: false,
  warnings: [] as { code: string; params: Record<string, string> }[],
}));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const api = {
    getNetworkTemplate: () => Promise.resolve({ hostname: { value: "", options: null }, domain: { value: "", options: null } }),
    getNetworkItem: () => Promise.resolve({}),
    previewNetworkChange: () => Promise.resolve({ token: "n".repeat(64), can_execute: true, requires_acknowledgement: false, blocks: [], risks: [], warnings: state.warnings, changes: [{ field: "hostname", before: null, after: "nas" }] }),
    executeNetworkChange: () => Promise.resolve({ status: "applied", uuid: "u1", verified: true, mismatches: [], backup_id: "b1.xml" }),
    checkNetworkExists: (id: string, body: { kind: string; fields: Record<string, string> }) => {
      state.checked.push({ id, ...body });
      return state.fail ? Promise.reject(new Error("down")) : Promise.resolve(state.verdicts[id] ?? { state: "absent", differs: [] });
    },
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    me: () => Promise.resolve({ authenticated: true, permissions: [] }),
  };
  return { ...actual, api };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import { NetworkChangeModal } from "@/components/NetworkChangeModal";

const PEERS = [{ id: "h2", name: "fw-b" }];

async function addToDone(props: { peers?: { id: string; name: string }[]; cameFrom?: { id: string; name: string }[] } = {}) {
  const onTransfer = vi.fn();
  render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_host" action="add" peers={props.peers ?? PEERS} cameFrom={props.cameFrom} onTransfer={onTransfer} onClose={() => {}} onDone={() => {}} />);
  fireEvent.click(await screen.findByRole("button", { name: "network.change.toPreview" }));
  fireEvent.click(await screen.findByRole("button", { name: "network.change.apply" }));
  await screen.findByText("network.change.verified");
  return onTransfer;
}

beforeEach(() => {
  document.body.replaceChildren();
  state.verdicts = {};
  state.checked = [];
  state.fail = false;
  state.warnings = [];
});

describe("the result of an add checks the partner before it offers the transfer", () => {
  it("offers the button when the entry is not there, and asked the partner about exactly what was sent", async () => {
    const onTransfer = await addToDone();
    const button = await screen.findByRole("button", { name: "network.change.transfer" });
    await waitFor(() => expect(button).toBeEnabled());
    expect(state.checked).toHaveLength(1);
    expect(state.checked[0]).toMatchObject({ id: "h2", kind: "dns_host" });
    expect(screen.queryByTestId("network-exists-h2")).not.toBeInTheDocument();
    fireEvent.click(button);
    expect(onTransfer).toHaveBeenCalledTimes(1);
  });

  it("shows 'Already on' instead of the button when the same entry is there", async () => {
    state.verdicts = { h2: { state: "same", uuid: "x", differs: [] } };
    await addToDone();
    expect(await screen.findByTestId("network-exists-h2")).toHaveTextContent("network.change.alreadyOn");
    expect(screen.queryByRole("button", { name: "network.change.transfer" })).not.toBeInTheDocument();
  });

  it("keeps the button and names the differing fields when the entry is there with other values", async () => {
    state.verdicts = { h2: { state: "different", uuid: "x", differs: ["server"] } };
    await addToDone();
    expect(await screen.findByTestId("network-exists-other-h2")).toHaveTextContent("network.change.existsDifferent");
    expect(screen.getByRole("button", { name: "network.change.transfer" })).toBeEnabled();
  });

  it("keeps the button when the check is unknown or fails", async () => {
    state.verdicts = { h2: { state: "unknown", differs: [] } };
    await addToDone();
    await waitFor(() => expect(screen.getByRole("button", { name: "network.change.transfer" })).toBeEnabled());
    expect(screen.queryByTestId("network-exists-h2")).not.toBeInTheDocument();
  });

  it("keeps the button when the request to the partner fails", async () => {
    state.fail = true;
    await addToDone();
    await waitFor(() => expect(screen.getByRole("button", { name: "network.change.transfer" })).toBeEnabled());
  });

  it("decides for each partner of a larger cluster on its own", async () => {
    state.verdicts = { h2: { state: "same", differs: [] } };
    await addToDone({ peers: [...PEERS, { id: "h3", name: "fw-c" }] });
    expect(await screen.findByTestId("network-exists-h2")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole("button", { name: "network.change.transfer" })).toBeEnabled());
    expect(screen.getAllByRole("button", { name: "network.change.transfer" })).toHaveLength(1);
  });
});

describe("a dialog that came from a firewall never offers the way back", () => {
  it("offers no transfer to the origin, and does not even ask it", async () => {
    await addToDone({ peers: [{ id: "h2", name: "fw-b" }], cameFrom: [{ id: "h2", name: "fw-b" }] });
    expect(screen.queryByRole("button", { name: "network.change.transfer" })).not.toBeInTheDocument();
    expect(screen.queryByText("network.change.transferHint")).not.toBeInTheDocument();
    expect(state.checked).toHaveLength(0);
  });

  it("still offers the other partners of a cluster of three", async () => {
    await addToDone({ peers: [{ id: "h2", name: "fw-b" }, { id: "h3", name: "fw-c" }], cameFrom: [{ id: "h2", name: "fw-b" }] });
    await waitFor(() => expect(screen.getByRole("button", { name: "network.change.transfer" })).toBeEnabled());
    expect(state.checked.map((c) => c.id)).toEqual(["h3"]);
  });
});

describe("the preview of the dialog on the partner says when the entry is there already", () => {
  async function toReview() {
    state.warnings = [{ code: "entry_exists_same", params: { host: "fw-a" } }];
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_host" action="add" onClose={() => {}} onDone={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "network.change.toPreview" }));
    await screen.findByTestId("network-exists-same");
  }

  it("blocks the roll-out until the duplicate is ticked", async () => {
    await toReview();
    const apply = screen.getByRole("button", { name: "network.change.apply" });
    expect(apply).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox", { name: "network.change.duplicateAck" }));
    expect(apply).toBeEnabled();
  });

  it("does not list the duplicate warning a second time in the plain list", async () => {
    await toReview();
    expect(screen.getAllByText("network.warnings.entry_exists_same")).toHaveLength(1);
  });

  it("asks for no tick when the entry is not there", async () => {
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_host" action="add" onClose={() => {}} onDone={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "network.change.toPreview" }));
    expect(await screen.findByRole("button", { name: "network.change.apply" })).toBeEnabled();
    expect(screen.queryByTestId("network-exists-same")).not.toBeInTheDocument();
  });
});

describe("RV33: warnings of the preview", () => {
  it("shows a route for a known network as an amber note, not in the grey list, and does not block", async () => {
    state.warnings = [{ code: "entry_route_network_exists", params: { host: "fw-a", via: "WAN_GW" } }];
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="route" action="add" onClose={() => {}} onDone={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "network.change.toPreview" }));
    expect(await screen.findByTestId("network-route-exists")).toHaveTextContent("network.warnings.entry_route_network_exists");
    expect(screen.getAllByText("network.warnings.entry_route_network_exists")).toHaveLength(1);
    expect(screen.getByRole("button", { name: "network.change.apply" })).toBeEnabled();
  });

  it("does not say the same change may be needed on the firewall the dialog came from", async () => {
    state.warnings = [{ code: "cluster_peers", params: { hosts: "fw-b" } }];
    render(<NetworkChangeModal hostId="h2" hostName="fw-b" kind="dns_host" action="add" cameFrom={[{ id: "h1", name: "fw-b" }]} onClose={() => {}} onDone={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "network.change.toPreview" }));
    expect(await screen.findByRole("button", { name: "network.change.apply" })).toBeEnabled();
    expect(screen.queryByText("network.warnings.cluster_peers")).not.toBeInTheDocument();
  });

  it("carries the sync note of a tunable or log target into the result (no transfer is offered there)", async () => {
    state.warnings = [{ code: "system_sync_copies_to_partner", params: { host: "fw-a", item: "System Tunables", receivers: "fw-b" } }];
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="tunable" action="add" onClose={() => {}} onDone={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "network.change.toPreview" }));
    fireEvent.click(await screen.findByRole("button", { name: "network.change.apply" }));
    await screen.findByText("network.change.verified");
    expect(screen.getByTestId("network-system-sync-note")).toHaveTextContent("network.warnings.system_sync_copies_to_partner");
  });
});

describe("RV39: a dialog handed on by 'Transfer to ...' names the firewall it writes to", () => {
  const ORIGIN = [{ id: "h1", name: "fw-a" }];
  const openOnPartner = (kind: "dns_host" | "route" = "dns_host") =>
    render(<NetworkChangeModal hostId="h2" hostName="fw-b" kind={kind} action="add" cameFrom={ORIGIN} onClose={() => {}} onDone={() => {}} />);

  it("puts the firewall into the title and a 'written to' line into the review and the result", async () => {
    openOnPartner();
    expect(await screen.findByRole("heading", { name: "network.change.titleOn" })).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("button", { name: "network.change.toPreview" }));
    expect(await screen.findByTestId("network-written-to")).toHaveTextContent("network.change.writtenTo");
    fireEvent.click(await screen.findByRole("button", { name: "network.change.apply" }));
    await screen.findByText("network.change.verified");
    expect(screen.getByTestId("network-written-to")).toBeInTheDocument();
  });

  it("does the same for other kinds that offer a transfer", async () => {
    openOnPartner("route");
    expect(await screen.findByRole("heading", { name: "network.change.titleOn" })).toBeInTheDocument();
  });

  it("leaves the dialog that was opened on its own firewall as it was", async () => {
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_host" action="add" onClose={() => {}} onDone={() => {}} />);
    expect(await screen.findByRole("heading", { name: "network.change.title.add" })).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("button", { name: "network.change.toPreview" }));
    await screen.findByRole("button", { name: "network.change.apply" });
    expect(screen.queryByTestId("network-written-to")).not.toBeInTheDocument();
  });
});

describe("RV39: the cluster hint next to 'the entry exists already'", () => {
  async function review(peerVerdict: unknown) {
    state.warnings = [{ code: "entry_exists_same", params: { host: "fw-b" } }, { code: "cluster_peers", params: { hosts: "fw-a" } }];
    if (peerVerdict) state.verdicts = { h1: peerVerdict };
    render(<NetworkChangeModal hostId="h2" hostName="fw-b" kind="dns_host" action="add" peers={[{ id: "h1", name: "fw-a" }]} onClose={() => {}} onDone={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "network.change.toPreview" }));
    await screen.findByTestId("network-exists-same");
  }

  it("is left out when the partner holds the entry with the same values", async () => {
    await review({ state: "same", differs: [] });
    await waitFor(() => expect(state.checked.map((c) => c.id)).toEqual(["h1"]));
    expect(screen.queryByText("network.warnings.cluster_peers")).not.toBeInTheDocument();
  });

  it("stays when the partner has no such entry, or has it with other values", async () => {
    await review({ state: "absent", differs: [] });
    expect(await screen.findByText("network.warnings.cluster_peers")).toBeInTheDocument();
  });

  it("stays when the partner could not be read", async () => {
    state.fail = true;
    await review(null);
    expect(await screen.findByText("network.warnings.cluster_peers")).toBeInTheDocument();
  });
});
