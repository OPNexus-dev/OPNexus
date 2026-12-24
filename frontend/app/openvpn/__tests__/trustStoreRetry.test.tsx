import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// N12 (1.47 stale-state audit): a failed read of a firewall's certificates and CAs is tried again when the editor is opened again.
const getHostCertificates = vi.fn();
const instance = () => ({
  id: "i1", description: "Site VPN", role: "server", proto: "udp", port: "1194", local: "", remote: "", server_network: "198.51.100.0/24",
  cert_refs: {}, ca_refs: {}, tls_key_enabled: false, tls_key_mode: "crypt", enabled: true, target_host_ids: ["h1"], target_group_ids: [],
  tls_key_material_set: false, created_at: "c", updated_at: "u1", effective_host_ids: ["h1"], workflow_state: "draft",
  workflow_counts: { targets: 1, active_targets: 1, changes: 0, errors: 0, retained: 0 }, deployments: [],
});

vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams("") }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.reject(new Error("unknown")),
    listOpenVpnInstances: () => Promise.resolve([instance()]),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw1", status: "online", enabled: true }]),
    listGroups: () => Promise.resolve([]),
    getHostCertificates: (...a: unknown[]) => getHostCertificates(...a),
    getHostCas: () => Promise.resolve([]),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import OpenVpnPage from "@/app/openvpn/page";

beforeEach(() => { getHostCertificates.mockReset(); });

describe("OpenVPN editor: trust store of the target firewalls", () => {
  it("asks again after a failed read when the editor is opened again", async () => {
    getHostCertificates.mockRejectedValueOnce(new Error("down")).mockResolvedValue([]);
    render(<OpenVpnPage />);
    fireEvent.click(await screen.findByRole("button", { name: /rules\.edit/ }));
    await waitFor(() => expect(getHostCertificates).toHaveBeenCalledTimes(1));
    fireEvent.click(await screen.findByRole("button", { name: /common\.cancel/ }));
    fireEvent.click(await screen.findByRole("button", { name: /rules\.edit/ }));
    await waitFor(() => expect(getHostCertificates).toHaveBeenCalledTimes(2));
  });
});
