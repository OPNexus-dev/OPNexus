import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { HostNetwork } from "@/lib/api";
import type { DhcpServices } from "@/lib/dhcp";

// 1.45 rc2, F-A (live test of rc1): the setup assistant vanished after "save". Saving switches "HA on" in the configuration, the card reads again and used to
// show the assistant only while HA was off. This test runs the real card with the real assistant (batch and sync dialogs are stubs) through exactly that flow:
// save -> the card reads "HA on" -> the assistant stays and step 3 (copy) is reachable; and a closed assistant leaves "saved, not applied" on the card with a way back.
const api = vi.hoisted(() => ({
  listHosts: vi.fn(), getFirmwareInfo: vi.fn(), getHostNetwork: vi.fn(), getDhcpOverview: vi.fn(), previewHaSync: vi.fn(), applyNetworkBatch: vi.fn(), getKeaHa: vi.fn(),
}));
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
  NetworkBatchModal: (props: { onSaved: (r: unknown) => void; onClose: () => void; onDone: () => void }) => (
    <div data-testid="batch-modal"><button onClick={() => { props.onDone(); props.onSaved({ status: "saved", batch_id: "b-1" }); }}>save-it</button><button onClick={props.onClose}>close-batch</button></div>
  ),
}));
vi.mock("@/components/network/HaSyncNow", () => ({
  HaSyncNow: () => null,
  SyncDialog: (props: { onClose: () => void; onDone: (r?: { verified: boolean }) => void }) => <div data-testid="sync-modal"><button onClick={() => props.onDone({ verified: true })}>copy-it</button><button onClick={() => props.onDone({ verified: false })}>copy-unverified</button><button onClick={props.onClose}>close-sync</button></div>,
}));
vi.mock("@/components/network/DhcpKeaHaState", () => ({ DhcpKeaHaState: () => <div data-testid="ha-state" /> }));

import { DhcpKeaHa } from "@/components/network/DhcpKeaHa";

const ha = (over: Record<string, unknown> = {}) => ({ enabled: false, this_server_name_effective: "fw-a", explicit_name: false, peers: [], ctrl_port: 8000, kea_state: "running", ...over });
const kea = { installed: true, enabled: true, running: true, interfaces: ["lan"] };
const services = { backend: "kea", dnsmasq: { ...kea, enabled: false, interfaces: [] }, kea, isc: {}, unavailable: [] } as unknown as DhcpServices;
const network = { host_id: "a", host_name: "fw-a" } as unknown as HostNetwork;
const SAVED = { batch_id: "b-1", saved_at: "2026-12-15T10:00:00Z", label: "Set up Kea HA" };
// what the firewall (the card's read) answers right now
const card = vi.hoisted(() => ({ ha: false, saved: false, fail: false }));

function wire() {
  card.ha = false; card.saved = false; card.fail = false;
  api.listHosts.mockResolvedValue([
    { id: "a", name: "fw-a", base_url: "https://203.0.113.1", cluster_name: "ha1", enabled: true },
    { id: "b", name: "fw-b", base_url: "https://203.0.113.2", cluster_name: "ha1", enabled: true },
  ]);
  api.getFirmwareInfo.mockResolvedValue({ product_version: "26.7.10" });
  api.getHostNetwork.mockImplementation((id: string) => Promise.resolve({ interfaces: [{ device: "vtnet1", identifier: "lan", addresses: [{ address: id === "a" ? "198.18.30.2/24" : "198.18.30.3/24", vhid: null }] }] }));
  api.getDhcpOverview.mockImplementation((id: string) => Promise.resolve({ host_id: id, services, kea_ha: ha({ this_server_name_effective: id === "a" ? "fw-a" : "fw-b" }) }));
  api.previewHaSync.mockResolvedValue({ token: "t", item: "kea", service: "kea-dhcp", host_id: "a", host_name: "fw-a", receivers: ["fw-b"], ticked: ["kea"], risks: [], warnings: [], blocks: [], requires_acknowledgement: true, can_execute: true });
  api.applyNetworkBatch.mockResolvedValue({ status: "applied", batch_id: "b-1", apply: { kea: "ok" }, duration_ms: 20000 });
  api.getKeaHa.mockImplementation((id: string) => {
    if (card.fail) return Promise.reject(new Error("kea restarting"));
    return Promise.resolve({ host_id: id, status: "ok", findings: [], kea_ha: ha({ enabled: id === "a" && card.ha, this_server_name_effective: id === "a" ? "fw-a" : "fw-b", stored_peers: id === "a" && !card.ha ? [] : undefined }),
      saved_batch: id === "a" && card.saved ? SAVED : null });
  });
}
const mount = () => render(<DhcpKeaHa network={network} onChange={vi.fn()} readOnly={false} services={services} />);
async function toCopyStep() {
  fireEvent.click(await screen.findByText("dhcp.kea.setup.button"));
  await screen.findByTestId("kea-setup-checks");
  fireEvent.click(screen.getByTestId("kea-setup-save"));
  card.ha = true; card.saved = true;            // the save writes the rows: from now on the card reads "HA on" and a saved batch
  fireEvent.click(screen.getByText("save-it"));
  fireEvent.click(screen.getByText("close-batch"));
}

beforeEach(() => {
  document.body.replaceChildren();
  for (const f of Object.values(api)) f.mockReset();
  wire();
});

describe("the setup assistant on the Kea HA card (F-A)", () => {
  it("stays open when the card reads \"HA on\" after the save, and step 3 (copy) and the apply are reachable", async () => {
    mount();
    await toCopyStep();
    await screen.findByTestId("kea-setup-copy");
    expect(api.getKeaHa.mock.calls.filter(([id]) => id === "a").length).toBeGreaterThan(2);       // the card did read again (HA on, saved batch) ...
    await waitFor(() => expect(screen.getByTestId("dhcp-kea-ha-pending")).toBeInTheDocument());    // ... and says so
    expect(screen.getByTestId("kea-setup")).toBeInTheDocument();                                  // ... but the assistant is still there
    expect(screen.queryByTestId("kea-setup-entry")).toBeNull();
    fireEvent.click(screen.getByTestId("kea-setup-copy-button"));
    fireEvent.click(screen.getByText("copy-it"));
    fireEvent.click(screen.getByText("close-sync"));
    fireEvent.click(await screen.findByTestId("kea-setup-to-apply"));
    expect(api.applyNetworkBatch).not.toHaveBeenCalled();
    card.fail = true;                                   // Kea restarts while it applies: the card's read can fail, the assistant must not go
    fireEvent.click(screen.getByTestId("kea-setup-apply-button"));
    await screen.findByTestId("kea-setup-done");
    expect(api.applyNetworkBatch).toHaveBeenCalledWith("a", "b-1");
    card.fail = false; card.saved = false;
    fireEvent.click(screen.getByText("common.close"));
    await waitFor(() => expect(screen.queryByTestId("kea-setup")).toBeNull());
    await waitFor(() => expect(screen.queryByTestId("dhcp-kea-ha-pending")).toBeNull());          // applied: nothing pending any more
    expect(screen.getByTestId("dhcp-kea-ha-settings")).toBeInTheDocument();
  });

  it("does not show \"HA on\" while a setup is saved and not applied, and gives the way back into the assistant (resume at the copy step)", async () => {
    mount();
    await toCopyStep();
    await screen.findByTestId("kea-setup-copy");
    fireEvent.click(screen.getByText("dhcp.kea.setup.later"));                    // close the assistant between save and apply
    await waitFor(() => expect(screen.queryByTestId("kea-setup")).toBeNull());
    const pending = await screen.findByTestId("dhcp-kea-ha-pending");
    expect(pending).toHaveTextContent("network.dhcp.keaHa.pendingTitle");
    expect(screen.getByTestId("dhcp-kea-ha-pending-badge")).toHaveTextContent("network.dhcp.keaHa.pendingBadge");
    expect(screen.queryByText("network.dhcp.keaHa.on")).toBeNull();               // no green "HA on"
    fireEvent.click(screen.getByTestId("kea-setup-resume"));
    await screen.findByTestId("kea-setup-copy");                                  // the assistant opens at step 3 with the saved batch
    expect(screen.queryByTestId("kea-setup-checks")).toBeNull();
    fireEvent.click(screen.getByTestId("kea-setup-copy-button"));
    fireEvent.click(screen.getByText("copy-it"));
    fireEvent.click(screen.getByText("close-sync"));
    fireEvent.click(await screen.findByTestId("kea-setup-to-apply"));
    fireEvent.click(screen.getByTestId("kea-setup-apply-button"));
    await screen.findByTestId("kea-setup-done");
    expect(api.applyNetworkBatch).toHaveBeenCalledWith("a", "b-1");
  });

  it("shows plain \"HA on\" and no entry when HA is on and nothing is pending", async () => {
    card.ha = true;
    mount();
    await screen.findByTestId("dhcp-kea-ha-settings");
    expect(screen.getByText("network.dhcp.keaHa.on")).toBeInTheDocument();
    expect(screen.queryByTestId("dhcp-kea-ha-pending")).toBeNull();
    expect(screen.queryByTestId("kea-setup-entry")).toBeNull();
  });
});
