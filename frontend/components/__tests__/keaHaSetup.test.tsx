import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// 1.45 K2: the assistant "Set up HA". The server calls are mocked; the batch dialog and the sync dialog are stubs (they have their own tests): what is
// tested here is the order (check, save, copy, apply, result), what the assistant hands to the batch and that nothing is applied before the person says so.
const api = vi.hoisted(() => ({
  listHosts: vi.fn(), getFirmwareInfo: vi.fn(), getHostNetwork: vi.fn(), getDhcpOverview: vi.fn(), previewHaSync: vi.fn(), applyNetworkBatch: vi.fn(), getKeaHa: vi.fn(),
}));
const batch = vi.hoisted(() => ({ props: null as null | Record<string, unknown> }));
vi.mock("@/lib/api", async (importOriginal) => ({ ...(await importOriginal<typeof import("@/lib/api")>()), api }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/usePermissions", () => ({ useHolds: () => true }));
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({
    language: "en", locale: "en-GB", setLanguage: () => {},
    t: (key: string, params?: Record<string, string | number>) => (params ? `${key} ${Object.values(params).join("|")}` : key),
    ts: (s: string) => s,
    errorMessage: (e: unknown, fallback = "common.requestFailed") => (e as { code?: string } | null)?.code ?? fallback,
  }),
}));
vi.mock("@/components/network/NetworkBatchModal", () => ({
  NetworkBatchModal: (props: Record<string, unknown> & { onSaved: (r: unknown) => void; onClose: () => void; onDone: () => void }) => {
    batch.props = props;
    return <div data-testid="batch-modal"><button onClick={() => { props.onDone(); props.onSaved({ status: "saved", batch_id: "b-1" }); }}>save-it</button><button onClick={props.onClose}>close-batch</button></div>;
  },
}));
vi.mock("@/components/network/HaSyncNow", () => ({
  SyncDialog: (props: { onClose: () => void; onDone: (r?: { verified: boolean }) => void }) => <div data-testid="sync-modal"><button onClick={() => props.onDone({ verified: true })}>copy-it</button><button onClick={() => props.onDone({ verified: false })}>copy-unverified</button><button onClick={props.onClose}>close-sync</button></div>,
}));
vi.mock("@/components/network/DhcpKeaHaState", () => ({ DhcpKeaHaState: () => <div data-testid="ha-state" /> }));

import { DhcpKeaHaSetup } from "@/components/network/DhcpKeaHaSetup";

const ha = (over: Record<string, unknown> = {}) => ({ enabled: false, this_server_name_effective: "x", explicit_name: false, peers: [], ctrl_port: 8000, kea_state: "running", ...over });
// by default every firewall reports its own host name, equal to the OPNexus name (a, b -> fw-a, fw-b)
const nameOf = (id: string, real: Record<string, string | null>) => (id in real ? real[id] : id === "a" ? "fw-a" : "fw-b");
const overview = (over: Record<string, unknown> = {}) => ({
  host_id: "x", services: { backend: "kea", kea: { installed: true, enabled: true, running: true, interfaces: ["lan"] }, dnsmasq: { installed: true, enabled: false, running: false, interfaces: [] }, isc: {}, unavailable: [] },
  kea_ha: ha(), ...over,
});
const net = (address: string) => ({ interfaces: [{ device: "vtnet1", identifier: "lan", addresses: [{ address: `${address}/24`, vhid: null }, { address: "198.18.30.1/24", vhid: "1" }] }, { device: "vtnet0", identifier: "wan", addresses: [] }] });
const hosts = [
  { id: "a", name: "fw-a", base_url: "https://203.0.113.1", cluster_name: "ha1", enabled: true },
  { id: "b", name: "fw-b", base_url: "https://203.0.113.2", cluster_name: "ha1", enabled: true },
];
const setup = (over: { hosts?: unknown[]; storedA?: unknown; overviewB?: unknown; syncBlocked?: boolean; real?: Record<string, string | null>; syncRole?: string } = {}) => {
  const real = over.real ?? {};
  api.listHosts.mockResolvedValue(over.hosts ?? hosts);
  api.getFirmwareInfo.mockResolvedValue({ product_id: "opnsense", product_version: "26.7.10" });
  api.getHostNetwork.mockImplementation((id: string) => Promise.resolve(net(id === "a" ? "198.18.30.2" : "198.18.30.3")));
  const named = (id: string) => ha({ this_server_name_effective: nameOf(id, real) ?? "" });
  api.getDhcpOverview.mockImplementation((id: string) => Promise.resolve(id === "b" && over.overviewB ? over.overviewB : overview({ kea_ha: named(id) })));
  api.getKeaHa.mockImplementation((id: string) => Promise.resolve({ host_id: id, status: "ok", kea_ha: { ...named(id), ...(id === "a" && over.storedA !== undefined ? { stored_peers: over.storedA } : {}) }, findings: [] }));
  api.previewHaSync.mockResolvedValue({ token: "t", item: "kea", service: "kea-dhcp", host_id: "a", host_name: "fw-a", receivers: over.syncRole === "none" ? [] : ["fw-b"], ticked: ["kea"], risks: [], warnings: [],
    blocks: over.syncBlocked ? [{ code: "hasync_not_source", params: { role: over.syncRole ?? "receiver", source: over.syncRole === "none" ? "" : "fw-b" } }] : [], requires_acknowledgement: true, can_execute: !over.syncBlocked });
};
const open = () => render(<DhcpKeaHaSetup hostId="a" hostName="fw-a" onClose={vi.fn()} onDone={vi.fn()} />);

beforeEach(() => {
  document.body.replaceChildren();
  for (const f of Object.values(api)) f.mockReset();
  batch.props = null;
});

describe("DhcpKeaHaSetup", () => {
  it("reads both nodes, proposes the peers from the host names and announces the DHCP gap before anything is written", async () => {
    setup();
    open();
    await screen.findByTestId("kea-setup-checks");
    expect(["firmware", "interfaces", "kea", "sync", "names", "addresses", "port", "dnsmasq", "existing"].map((id) => screen.getByTestId(`kea-setup-check-${id}`).textContent)).toEqual(
      Array(9).fill(expect.stringContaining("dhcp.kea.setup.state.ok")),
    );
    expect(screen.getByTestId("kea-setup-url-0")).toHaveValue("http://198.18.30.2:8001/");
    expect(screen.getByTestId("kea-setup-url-1")).toHaveValue("http://198.18.30.3:8001/");
    expect(screen.getByTestId("kea-setup-gap")).toHaveTextContent("dhcp.kea.setup.gapHint");
    expect(api.applyNetworkBatch).not.toHaveBeenCalled();
    expect(screen.getByTestId("kea-setup-save")).toBeEnabled();
  });

  it("F-C: a partner without Kea configured gets the address on the interface the other node serves, not its management address", async () => {
    setup({ overviewB: overview({ services: { ...overview().services, kea: { installed: true, enabled: false, running: false, interfaces: [] } } }) });
    open();
    await screen.findByTestId("kea-setup-checks");
    expect(screen.getByTestId("kea-setup-url-0")).toHaveValue("http://198.18.30.2:8001/");
    expect(screen.getByTestId("kea-setup-url-1")).toHaveValue("http://198.18.30.3:8001/");     // the LAN address, never 203.0.113.x (the address of OPNexus)
    expect(screen.getByTestId("kea-setup-check-addresses")).toHaveTextContent("dhcp.kea.setup.state.ok");
  });

  it("F-C: where no address can be determined nothing is proposed, the check says so, and saving waits for the person", async () => {
    setup({ overviewB: overview({ services: { ...overview().services, kea: { installed: true, enabled: false, running: false, interfaces: [] } } }) });
    api.getHostNetwork.mockImplementation((id: string) => Promise.resolve(id === "a" ? net("198.18.30.2") : { interfaces: [{ device: "vtnet0", identifier: "wan", addresses: [{ address: "203.0.113.2/24", vhid: null }] }, { device: "vtnet1", identifier: "lan", addresses: [{ address: "198.18.30.9/24", vhid: "1" }] }] }));
    open();
    await screen.findByTestId("kea-setup-checks");
    expect(screen.getByTestId("kea-setup-url-1")).toHaveValue("");                              // only a CARP address on lan: nothing is proposed
    expect(screen.getByTestId("kea-setup-url-0")).toHaveValue("http://198.18.30.2:8001/");
    expect(screen.getByTestId("kea-setup-check-addresses")).toHaveTextContent("dhcp.kea.setup.state.unknown");
    expect(screen.getByTestId("kea-setup-check-addresses")).toHaveTextContent("dhcp.kea.setup.check.addresses.unknown address|fw-b");
    expect(screen.getByTestId("kea-setup-save")).toBeDisabled();
    fireEvent.change(screen.getByTestId("kea-setup-url-1"), { target: { value: "http://198.18.30.3:8001/" } });
    expect(screen.getByTestId("kea-setup-save")).toBeEnabled();
  });

  it("F-C: the Control Agent port is taken from the HA read of the node while HA is still off (the check is no longer always unknown)", async () => {
    setup();
    // the overview leaves the runtime part out while HA is off; the HA read of the node carries it
    api.getDhcpOverview.mockImplementation((id: string) => Promise.resolve(overview({ kea_ha: ha({ this_server_name_effective: id === "a" ? "fw-a" : "fw-b", ctrl_port: null, kea_state: "" }) })));
    open();
    await screen.findByTestId("kea-setup-checks");
    expect(screen.getByTestId("kea-setup-check-port")).toHaveTextContent("dhcp.kea.setup.state.ok");
    // and a peer on that port is caught
    fireEvent.change(screen.getByTestId("kea-setup-url-1"), { target: { value: "http://198.18.30.3:8000/" } });
    expect(screen.getByTestId("kea-setup-check-port")).toHaveTextContent("dhcp.kea.setup.state.fail");
  });

  it("stops before the batch when a prerequisite fails and says which one", async () => {
    setup({ overviewB: overview({ services: { ...overview().services, dnsmasq: { installed: true, enabled: true, running: true, interfaces: ["lan"] } } }) });
    open();
    await screen.findByTestId("kea-setup-checks");
    expect(screen.getByTestId("kea-setup-check-dnsmasq")).toHaveTextContent("dhcp.kea.setup.state.fail");
    expect(screen.getByTestId("kea-setup-check-dnsmasq")).toHaveTextContent("dhcp.kea.setup.check.dnsmasq.fail fw-b");
    expect(screen.getByTestId("kea-setup-save")).toBeDisabled();
  });

  it("shows the peers left over on this firewall (HA off), changes the one with a matching name and leaves the right one alone (F-1)", async () => {
    const stored = [
      { uuid: "u-1", name: "fw-a", role: "standby", url_host: "192.0.2.9", url_port: 8001 },        // same name, wrong role and address: changed
      { uuid: "u-2", name: "fw-b", role: "standby", url_host: "198.18.30.3", url_port: 8001 },       // exactly right: no row
    ];
    setup({ storedA: stored });
    open();
    await screen.findByTestId("kea-setup-checks");
    expect(screen.getByTestId("kea-setup-check-existing")).toHaveTextContent("dhcp.kea.setup.state.ok");
    // only the peer that gets a row is "changed"; the one that is exactly right is said to be right as it is (1.45 rc2, F-E)
    expect(screen.getByTestId("kea-setup-existing-reuse")).toHaveTextContent("dhcp.kea.setup.check.existing.reuse");
    expect(screen.getByTestId("kea-setup-existing-kept")).toHaveTextContent("dhcp.kea.setup.check.existing.kept");
    fireEvent.click(screen.getByTestId("kea-setup-save"));
    const request = (batch.props as { request: { items: { kind: string; action: string; uuid?: string; fields: Record<string, string> }[] } }).request;
    expect(request.items.map((i) => `${i.kind}:${i.action}:${i.uuid ?? ""}`)).toEqual(["kea_peer:set:u-1", "kea_settings:set:"]);
    expect(request.items[0].fields).toEqual({ name: "fw-a", role: "primary", url: "http://198.18.30.2:8001/" });
  });

  it("stops and names a stored peer with another name, which has to be deleted first (F-1)", async () => {
    setup({ storedA: [{ uuid: "u-3", name: "old-fw", role: "primary", url_host: "192.0.2.77", url_port: 8001 }] });
    open();
    await screen.findByTestId("kea-setup-checks");
    expect(screen.getByTestId("kea-setup-check-existing")).toHaveTextContent("dhcp.kea.setup.state.fail");
    expect(screen.getByTestId("kea-setup-check-existing")).toHaveTextContent("old-fw (primary, 192.0.2.77:8001)");
    expect(screen.getByTestId("kea-setup-save")).toBeDisabled();
  });

  it("says unknown, not fine, when the stored peers could not be read, and does not stop (the server judges again)", async () => {
    setup();
    api.getKeaHa.mockRejectedValue(new Error("down"));
    open();
    await screen.findByTestId("kea-setup-checks");
    expect(screen.getByTestId("kea-setup-check-existing")).toHaveTextContent("dhcp.kea.setup.state.unknown");
    expect(screen.getByTestId("kea-setup-save")).toBeEnabled();
  });

  it("1.47: several checks that could not be read share ONE 'could not be read' sentence under the list, not one per row", async () => {
    setup();
    api.getKeaHa.mockRejectedValue(new Error("down"));
    api.getFirmwareInfo.mockRejectedValue(new Error("down"));
    open();
    await screen.findByTestId("kea-setup-checks");
    const list = screen.getByTestId("kea-setup-checks");
    const unknownRows = within(list).getAllByText("dhcp.kea.setup.state.unknown");
    expect(unknownRows.length).toBeGreaterThan(1);
    expect(screen.getAllByText("dhcp.kea.setup.unknownText")).toHaveLength(1);
    expect(screen.getByTestId("kea-setup-unknown-note")).toHaveTextContent("dhcp.kea.setup.unknownText");
    expect(within(list).queryByText("dhcp.kea.setup.unknownText")).toBeNull();
  });

  it("1.47: no note about unreadable checks while every check was read", async () => {
    setup();
    open();
    await screen.findByTestId("kea-setup-checks");
    expect(screen.queryByTestId("kea-setup-unknown-note")).toBeNull();
  });

  it("shows the server's block when this firewall is not the source of the sync", async () => {
    setup({ syncBlocked: true });
    open();
    await screen.findByTestId("kea-setup-checks");
    expect(screen.getByTestId("kea-setup-check-sync")).toHaveTextContent("network.blocks.hasync_not_source");
    expect(screen.getByTestId("kea-setup-save")).toBeDisabled();
  });

  it("proposes and checks the REAL host names, not the OPNexus names (rc1 finding: the preview refused names the check had passed)", async () => {
    setup({ real: { a: "OPNsense", b: "OPNsense02" } });
    open();
    await screen.findByTestId("kea-setup-checks");
    expect(screen.getByTestId("kea-setup-check-names")).toHaveTextContent("dhcp.kea.setup.state.ok");
    expect(screen.getByTestId("kea-setup-names-differs")).toHaveTextContent("fw-a: OPNsense; fw-b: OPNsense02");
    expect(screen.getByTestId("kea-setup-peers")).toHaveTextContent("OPNsense (network.dhcp.keaHa.role.primary)");
    fireEvent.click(screen.getByTestId("kea-setup-save"));
    const request = (batch.props as { request: { items: { kind: string; fields: Record<string, string> }[] } }).request;
    expect(request.items.filter((i) => i.kind === "kea_peer").map((i) => i.fields.name)).toEqual(["OPNsense", "OPNsense02"]);
  });

  it("says unknown, not OK, when a host name cannot be read, and gives the reason", async () => {
    setup({ real: { b: null } });
    open();
    await screen.findByTestId("kea-setup-checks");
    expect(screen.getByTestId("kea-setup-check-names")).toHaveTextContent("dhcp.kea.setup.state.unknown");
    expect(screen.getByTestId("kea-setup-check-names")).toHaveTextContent(/dhcp\.kea\.setup\.check\.names\.unknown hostname\|fw-b/);
    expect(screen.getByTestId("kea-setup-save")).toBeEnabled();
  });

  it("stops when both firewalls have the same host name", async () => {
    setup({ real: { a: "OPNsense", b: "OPNsense" } });
    open();
    await screen.findByTestId("kea-setup-checks");
    expect(screen.getByTestId("kea-setup-check-names")).toHaveTextContent("dhcp.kea.setup.check.names.fail.same");
    expect(screen.getByTestId("kea-setup-save")).toBeDisabled();
  });

  it("a firewall that syncs Kea to nobody: no empty brackets and no raw role word in the check", async () => {
    setup({ syncBlocked: true, syncRole: "none" });
    open();
    await screen.findByTestId("kea-setup-checks");
    const text = screen.getByTestId("kea-setup-check-sync").textContent ?? "";
    expect(text).toContain("dhcp.kea.setup.check.sync.fail.none");
    expect(text).toContain("network.blocks.hasync_not_source");
    expect(text).not.toMatch(/\(\s*\)/);
    expect(text).not.toMatch(/hasync_not_source\S* /);      // the block text carries no role parameter
  });

  it("needs a cluster with exactly one partner", async () => {
    setup({ hosts: [{ ...hosts[0], cluster_name: null }, hosts[1]] });
    open();
    expect(await screen.findByTestId("kea-setup-error")).toHaveTextContent("dhcp.kea.setup.noCluster");
    expect(api.getFirmwareInfo).not.toHaveBeenCalled();
  });

  it("refuses a peer address that is not a URL with a port", async () => {
    setup();
    open();
    await screen.findByTestId("kea-setup-checks");
    fireEvent.change(screen.getByTestId("kea-setup-url-1"), { target: { value: "198.18.30.3" } });
    expect(screen.getByTestId("kea-setup-url-invalid")).toBeInTheDocument();
    expect(screen.getByTestId("kea-setup-save")).toBeDisabled();
  });

  it("goes save (deferred batch: peers first, HA switch last) -> copy -> apply -> result, and applies only on the last click", async () => {
    setup();
    api.applyNetworkBatch.mockResolvedValue({ status: "applied", batch_id: "b-1", apply: { kea: "ok" }, duration_ms: 21000 });
    api.getKeaHa.mockResolvedValue({ host_id: "a", status: "ok", kea_ha: ha({ enabled: true }), findings: [{ id: "kea_ha.roles", severity: "info", passed: true, params: {} }] });
    open();
    await screen.findByTestId("kea-setup-checks");
    fireEvent.click(screen.getByTestId("kea-setup-save"));
    const request = (batch.props as { request: { items: { kind: string; action: string; fields: Record<string, string> }[]; defer_apply: boolean } }).request;
    expect(request.defer_apply).toBe(true);
    expect(request.items.map((i) => `${i.kind}:${i.action}`)).toEqual(["kea_peer:add", "kea_peer:add", "kea_settings:set"]);
    expect(request.items[0].fields).toEqual({ name: "fw-a", role: "primary", url: "http://198.18.30.2:8001/" });
    expect(request.items[2].fields).toEqual({ "ha.enabled": "1" });
    expect(Object.keys(request.items[2].fields)).not.toContain("ha.this_server_name");
    fireEvent.click(screen.getByText("save-it"));                    // the batch is saved, not applied
    fireEvent.click(screen.getByText("close-batch"));
    await screen.findByTestId("kea-setup-copy");
    expect(api.applyNetworkBatch).not.toHaveBeenCalled();
    expect(screen.getByTestId("kea-setup-to-apply")).toBeDisabled();  // not before the copy
    fireEvent.click(screen.getByTestId("kea-setup-copy-button"));
    fireEvent.click(screen.getByText("copy-it"));
    fireEvent.click(screen.getByText("close-sync"));
    await waitFor(() => expect(screen.getByTestId("kea-setup-to-apply")).toBeEnabled());
    fireEvent.click(screen.getByTestId("kea-setup-to-apply"));
    expect(screen.getByTestId("kea-setup-apply")).toHaveTextContent("dhcp.kea.setup.gapHint");
    expect(api.applyNetworkBatch).not.toHaveBeenCalled();
    fireEvent.click(screen.getByTestId("kea-setup-apply-button"));
    await screen.findByTestId("kea-setup-done");
    expect(api.applyNetworkBatch).toHaveBeenCalledWith("a", "b-1");
    expect(screen.getByTestId("kea-setup-ha-checks")).toBeInTheDocument();
    expect(screen.getByTestId("ha-state")).toBeInTheDocument();
  });

  it("an unconfirmed copy is not shown as copied and needs an extra confirmation before apply (RV15b M2)", async () => {
    setup();
    api.applyNetworkBatch.mockResolvedValue({ status: "applied", batch_id: "b-1", apply: { kea: "ok" }, duration_ms: 21000 });
    api.getKeaHa.mockResolvedValue({ host_id: "a", status: "ok", kea_ha: ha({ enabled: true }), findings: [] });
    open();
    await screen.findByTestId("kea-setup-checks");
    fireEvent.click(screen.getByTestId("kea-setup-save"));
    fireEvent.click(screen.getByText("save-it"));
    fireEvent.click(screen.getByText("close-batch"));
    await screen.findByTestId("kea-setup-copy");
    fireEvent.click(screen.getByTestId("kea-setup-copy-button"));
    fireEvent.click(screen.getByText("copy-unverified"));
    fireEvent.click(screen.getByText("close-sync"));
    await screen.findByTestId("kea-setup-copy-unverified");
    expect(screen.queryByText("dhcp.kea.setup.copied")).toBeNull();
    expect(screen.getByText("dhcp.kea.setup.copiedUnverified")).toBeInTheDocument();
    expect(screen.getByTestId("kea-setup-to-apply")).toBeDisabled();
    fireEvent.click(screen.getByTestId("kea-setup-ack-unverified"));
    expect(screen.getByTestId("kea-setup-to-apply")).toBeEnabled();
    // a second sync that is confirmed replaces the warning
    fireEvent.click(screen.getByTestId("kea-setup-copy-button"));
    fireEvent.click(screen.getByText("copy-it"));
    fireEvent.click(screen.getByText("close-sync"));
    await screen.findByText("dhcp.kea.setup.copied");
    expect(screen.queryByTestId("kea-setup-copy-unverified")).toBeNull();
    expect(screen.getByTestId("kea-setup-to-apply")).toBeEnabled();
  });

  it("goes back to the check when the batch dialog is closed without saving", async () => {
    setup();
    open();
    await screen.findByTestId("kea-setup-checks");
    fireEvent.click(screen.getByTestId("kea-setup-save"));
    fireEvent.click(screen.getByText("close-batch"));
    await screen.findByTestId("kea-setup-checks");
    expect(api.applyNetworkBatch).not.toHaveBeenCalled();
  });

  it("keeps the apply step when the apply is refused, with the server's message and a second try", async () => {
    setup();
    api.applyNetworkBatch.mockRejectedValueOnce(Object.assign(new Error("x"), { code: "NETWORK_BATCH_APPLY_REFUSED" }));
    open();
    await screen.findByTestId("kea-setup-checks");
    fireEvent.click(screen.getByTestId("kea-setup-save"));
    fireEvent.click(screen.getByText("save-it"));
    fireEvent.click(screen.getByText("close-batch"));
    await screen.findByTestId("kea-setup-copy");
    fireEvent.click(screen.getByTestId("kea-setup-copy-button"));
    fireEvent.click(screen.getByText("copy-it"));
    fireEvent.click(screen.getByText("close-sync"));
    fireEvent.click(await screen.findByTestId("kea-setup-to-apply"));
    fireEvent.click(screen.getByTestId("kea-setup-apply-button"));
    expect(await screen.findByTestId("kea-setup-error")).toHaveTextContent("NETWORK_BATCH_APPLY_REFUSED");
    expect(screen.getByTestId("kea-setup-apply")).toBeInTheDocument();
  });
});
