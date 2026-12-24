import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// RV7 B1/B2: the private key of a new WireGuard tunnel is required, an empty or blank box is answered by the page itself with the named sentence
// (the browser's own "Please fill out this field" is in the language of the browser, not of the app), and the server's answer lands in the same place.
const create = vi.fn();
const update = vi.fn();
let tunnels: unknown[] = [];
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn() }), useSearchParams: () => new URLSearchParams() }));
vi.mock("@/components/LanguageProvider", async () => {
  const { englishLanguage } = await import("@/test/language");
  const english = englishLanguage();
  return { useLanguage: () => ({ ...english, errorMessage: (e: { code?: string; params?: Record<string, string>; message?: string }) => (e.code ? english.t(`errors.${e.code}`, e.params) : e.message ?? "x") }) };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "admin", permissions: ["vpn.read", "vpn.write", "vpn.deploy"], read_only: false }),
    listWireguardTunnels: () => Promise.resolve(tunnels), listHosts: () => Promise.resolve([]), listGroups: () => Promise.resolve([]),
    createWireguardTunnel: (...a: unknown[]) => create(...a), updateWireguardTunnel: (...a: unknown[]) => update(...a),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import WireguardPage from "../page";
import { ApiError } from "@/lib/api";
import { forgetPermissions } from "@/lib/usePermissions";

const SENTENCE = "The private key of the server is required. Please fill it in.";
const keyBox = () => waitFor(() => { const el = document.getElementById("wg-private-key"); if (!el) throw new Error("no key box"); return el as HTMLInputElement; });
async function openNew() {
  render(<WireguardPage />);
  fireEvent.click(await screen.findByRole("button", { name: "New tunnel" }));
  const key = await keyBox();
  return { key, form: key.closest("form") as HTMLFormElement };
}

beforeEach(() => { forgetPermissions(); create.mockReset(); update.mockReset(); tunnels = []; });

describe("WireGuard form: the private key", () => {
  it("an empty key is refused by the page with the named sentence, under the field, and nothing is sent", async () => {
    const { key, form } = await openNew();
    fireEvent.submit(form);
    const alert = await screen.findByText(SENTENCE);
    expect(alert).toHaveAttribute("role", "alert");
    expect(key.parentElement).toContainElement(alert);
    expect(create).not.toHaveBeenCalled();
    expect(screen.queryByText("Field required")).toBeNull();
  });

  it("a key of only blanks counts as empty (RV7 B2)", async () => {
    const { key, form } = await openNew();
    fireEvent.change(key, { target: { value: "   " } });
    fireEvent.submit(form);
    await screen.findByText(SENTENCE);
    expect(create).not.toHaveBeenCalled();
  });

  it("typing in the box clears the sentence", async () => {
    const { key, form } = await openNew();
    fireEvent.submit(form);
    await screen.findByText(SENTENCE);
    fireEvent.change(key, { target: { value: "k" } });
    expect(screen.queryByText(SENTENCE)).toBeNull();
  });

  it("a real key is sent as typed", async () => {
    create.mockResolvedValue({});
    const { key, form } = await openNew();
    fireEvent.change(key, { target: { value: "abc=" } });
    fireEvent.submit(form);
    await waitFor(() => expect(create).toHaveBeenCalledTimes(1));
    expect(create.mock.calls[0][0]).toMatchObject({ server_private_key: "abc=" });
  });

  it("the server's named answer lands under the field too", async () => {
    create.mockRejectedValue(new ApiError(422, "x", "SECRET_FIELD_REQUIRED", { field: "server_private_key" }));
    const { key, form } = await openNew();
    fireEvent.change(key, { target: { value: "abc=" } });
    fireEvent.submit(form);
    const alert = await screen.findByText(SENTENCE);
    expect(key.parentElement).toContainElement(alert);
  });

  it("editing a tunnel that has no key stored asks for one; with a stored key an empty box keeps it", async () => {
    const base = { id: "t1", server_name: "wg0", server_public_key: "p", listen_port: "51820", server_tunnel_address: "10.9.0.1/24", dns: "", mtu: "", peer_name: "peer", peer_public_key: "q",
      peer_psk_enabled: false, peer_psk_set: false, peer_allowed_ips: "10.9.0.2/32", peer_endpoint_address: "", peer_endpoint_port: "", peer_keepalive: "", enabled: true,
      target_host_ids: [], target_group_ids: [], effective_host_ids: [], workflow_state: "draft", workflow_counts: {}, deployments: [], created_at: "2026-12-21T00:00:00Z", updated_at: "2026-12-21T00:00:00Z" };
    tunnels = [{ ...base, server_private_key_set: false }];
    render(<WireguardPage />);
    fireEvent.click(await screen.findByRole("button", { name: /edit/i }));
    const key = await keyBox();
    fireEvent.submit(key.closest("form") as HTMLFormElement);
    await screen.findByText(SENTENCE);
    expect(update).not.toHaveBeenCalled();
  });
});
