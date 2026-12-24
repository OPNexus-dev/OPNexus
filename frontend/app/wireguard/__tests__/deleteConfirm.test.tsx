import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// RV11: deleting a draft that was never rolled out is not described as removing it from target hosts.
let tunnels: unknown[] = [];
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn() }), useSearchParams: () => new URLSearchParams() }));
vi.mock("@/components/LanguageProvider", async () => {
  const { englishLanguage } = await import("@/test/language");
  const english = englishLanguage();
  return { useLanguage: () => ({ ...english, errorMessage: (e: { code?: string; params?: Record<string, string>; message?: string }) => (e.code ? english.t(`errors.${e.code}`, e.params) : e.message ?? "x") }) };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
const asked: string[] = [];
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => (text: string) => { asked.push(text); return Promise.resolve(false); } }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "admin", permissions: ["vpn.read", "vpn.write", "vpn.deploy"], read_only: false }),
    listWireguardTunnels: () => Promise.resolve(tunnels), listHosts: () => Promise.resolve([]), listGroups: () => Promise.resolve([]),
        approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import WireguardPage from "../page";
import { forgetPermissions } from "@/lib/usePermissions";

const tunnel = (deployments: unknown[]) => ({ id: "6b8b4567-327b-23c6-643c-98694c1ec25c", server_name: "wg0", server_public_key: "k".repeat(43) + "=", listen_port: "51820",
  server_tunnel_address: "192.0.2.1/24", dns: "", mtu: "", peer_name: "p1", peer_public_key: "k".repeat(43) + "=", server_private_key_set: true,
  peer_psk_enabled: false, peer_psk_set: false, peer_allowed_ips: "192.0.2.2/32", peer_endpoint_address: "", peer_endpoint_port: "", peer_keepalive: "", enabled: true,
  target_host_ids: [], target_group_ids: [], effective_host_ids: [], workflow_state: "draft", workflow_counts: {}, deployments, created_at: "2026-12-21T00:00:00Z", updated_at: "2026-12-21T00:00:00Z" });

beforeEach(() => { forgetPermissions(); tunnels = []; asked.length = 0; });

describe("WireGuard delete confirmation", () => {
  it("a draft without any roll-out gets the draft text", async () => {
    tunnels = [tunnel([])];
    render(<WireguardPage />);
    fireEvent.click(await screen.findByRole("button", { name: /delete/i }));
    await waitFor(() => expect(asked).toHaveLength(1));
    expect(asked[0]).toMatch(/draft/i);
    expect(asked[0]).not.toMatch(/target hosts/);
  });
  it("a tunnel that was rolled out keeps the text about the target hosts", async () => {
    tunnels = [tunnel([{ host_id: "6b8b4567-327b-23c6-643c-98694c1ec26d", host_name: "fw-a", status: "success", message: null }])];
    render(<WireguardPage />);
    fireEvent.click(await screen.findByRole("button", { name: /delete/i }));
    await waitFor(() => expect(asked).toHaveLength(1));
    expect(asked[0]).toMatch(/target hosts/);
  });
});
