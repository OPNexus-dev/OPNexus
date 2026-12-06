import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// R23 (1.43): the overlay settings and the link of a peer send their version and report "changed in the meantime".
const m = vi.hoisted(() => ({ getOverlay: vi.fn(), listHosts: vi.fn(), updateOverlay: vi.fn(), updateOverlayPeer: vi.fn() }));
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  locale: "en-GB",
  language: "en",
  errorMessage: (e: unknown) => `err:${(e as { code?: string }).code ?? (e as Error).message}`,
}));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => true, useHolds: () => true, usePermissions: () => ({ loaded: true, permissions: new Set<string>(), readOnly: false }) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));

import { ApiError } from "@/lib/api";
import { setViewport } from "@/test/viewport";
import OverlayPage from "../page";

const settings = (version: string, endpoint: string) => ({
  enabled: true, endpoint, subnet: "10.99.0.0/24", listen_port: 51820, hub_public_key: null, hub_address: "10.99.0.1", hub_state: "running", version,
});
const peer = (version: string, key: string) => ({
  id: "p1", name: "branch", ip: "10.99.0.2", public_key: key, host_id: null, host_name: null, connected: false, last_handshake_at: null, rx_bytes: 0, tx_bytes: 0, remote_endpoint: null, version,
});
const conflict = () => new ApiError(409, "changed", "EDIT_CONFLICT_BY", { by: "alice", at: "2026-12-04T10:30:00Z" });

beforeEach(() => {
  setViewport(1440);
  Object.values(m).forEach((fn) => fn.mockReset());
  m.listHosts.mockResolvedValue([]);
  m.getOverlay.mockResolvedValue({ settings: settings("s1", "vpn.example.com"), peers: [peer("p1v1", "AAAA=")] });
});

describe("Overlay settings (R23)", () => {
  it("sends the version, shows the notice on a refusal, keeps the input, reloads, and then uses the new version", async () => {
    m.updateOverlay.mockRejectedValueOnce(conflict());
    render(<OverlayPage />);
    const endpoint = (await screen.findByDisplayValue("vpn.example.com")) as HTMLInputElement;
    fireEvent.change(endpoint, { target: { value: "vpn2.example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.updateOverlay).toHaveBeenCalledTimes(1));
    expect(m.updateOverlay.mock.calls[0][0]).toMatchObject({ endpoint: "vpn2.example.com", expected_version: "s1" });
    const notice = await screen.findByTestId("edit-conflict");
    expect(notice).toHaveTextContent("alice");
    expect(endpoint.value).toBe("vpn2.example.com");

    m.getOverlay.mockResolvedValue({ settings: settings("s2", "hub.example.org"), peers: [peer("p1v1", "AAAA=")] });
    fireEvent.click(within(notice).getByRole("button", { name: "editConflict.reload" }));
    await waitFor(() => expect(screen.queryByTestId("edit-conflict")).toBeNull());
    await waitFor(() => expect(endpoint.value).toBe("hub.example.org"));
    m.updateOverlay.mockResolvedValue(settings("s3", "vpn3.example.com"));
    fireEvent.change(endpoint, { target: { value: "vpn3.example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.updateOverlay).toHaveBeenCalledTimes(2));
    expect(m.updateOverlay.mock.calls[1][0].expected_version).toBe("s2");
  });
});

describe("Overlay peer link (R23)", () => {
  async function openLink() {
    render(<OverlayPage />);
    const row = (await screen.findByText("branch")).closest("tr, li, [role='row']") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: "overlay.link" }));
    return (await screen.findByDisplayValue("AAAA=")) as HTMLInputElement;
  }

  it("sends the version of the peer", async () => {
    m.updateOverlayPeer.mockResolvedValue({ ok: true });
    const key = await openLink();
    fireEvent.change(key, { target: { value: "BBBB=" } });
    fireEvent.click(screen.getAllByRole("button", { name: "common.save" }).at(-1) as HTMLElement);
    await waitFor(() => expect(m.updateOverlayPeer).toHaveBeenCalledTimes(1));
    expect(m.updateOverlayPeer.mock.calls[0][0]).toBe("p1");
    expect(m.updateOverlayPeer.mock.calls[0][1]).toMatchObject({ public_key: "BBBB=", expected_version: "p1v1" });
  });

  it("a refusal keeps the typed key; 'Reload' opens the peer as it is now and the next save uses its version", async () => {
    m.updateOverlayPeer.mockRejectedValueOnce(conflict());
    const key = await openLink();
    fireEvent.change(key, { target: { value: "BBBB=" } });
    fireEvent.click(screen.getAllByRole("button", { name: "common.save" }).at(-1) as HTMLElement);
    const notice = await screen.findByTestId("edit-conflict");
    expect(notice).toHaveTextContent("alice");
    expect(key.value).toBe("BBBB=");
    m.getOverlay.mockResolvedValue({ settings: settings("s1", "vpn.example.com"), peers: [peer("p1v2", "CCCC=")] });
    fireEvent.click(within(notice).getByRole("button", { name: "editConflict.reload" }));
    const fresh = (await screen.findByDisplayValue("CCCC=")) as HTMLInputElement;
    expect(screen.queryByTestId("edit-conflict")).toBeNull();
    m.updateOverlayPeer.mockResolvedValue({ ok: true });
    fireEvent.change(fresh, { target: { value: "DDDD=" } });
    fireEvent.click(screen.getAllByRole("button", { name: "common.save" }).at(-1) as HTMLElement);
    await waitFor(() => expect(m.updateOverlayPeer).toHaveBeenCalledTimes(2));
    expect(m.updateOverlayPeer.mock.calls[1][1]).toMatchObject({ public_key: "DDDD=", expected_version: "p1v2" });
  });
});
