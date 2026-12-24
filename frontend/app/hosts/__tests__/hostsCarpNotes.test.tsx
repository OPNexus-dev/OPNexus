import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// Live test 1.47 re-test R1-7 / R1-8: the phone card cut the CARP demotion sentence after two lines ("... Die Firewall ist"), and a planned handover
// showed only a plain BACKUP badge.
const LONG = "CARP-Demotion-Zähler 10 (normal 0): Die Firewall ist weiterhin MASTER. Link-Status aller Schnittstellen mit CARP-VIPs und den Partner prüfen.";
const base = { base_url: "https://192.0.2.1", verify_tls: true, enabled: true, policy_hierarchy_group_id: null, tls_pinned: false, tls_fingerprint: null, cluster_name: "c1" };
let hosts: Record<string, unknown>[];
vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams() }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "admin", permissions: ["hosts.read", "hosts.manage"], read_only: false }),
    listHosts: () => Promise.resolve(hosts),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import { forgetPermissions } from "@/lib/usePermissions";
import { forgetMayRead } from "@/lib/mayRead";
import { setViewport } from "@/test/viewport";
import HostsPage from "../page";

beforeEach(() => { forgetPermissions(); forgetMayRead(); setViewport(390); });

describe("host list CARP notes", () => {
  it("shows the whole demotion sentence on a phone card, not clamped to two lines", async () => {
    hosts = [{ ...base, id: "h1", name: "fw-1", status: "online", carp_status: "MASTER", status_detail: LONG, carp_maintenance_mode: false }];
    render(<HostsPage />);
    const note = (await screen.findAllByText(/weiterhin MASTER|still MASTER/))[0];
    expect(note.className).not.toMatch(/line-clamp/);
    expect(note.className).toContain("break-words");
  });

  it("says a BACKUP in CARP maintenance mode was handed over on purpose", async () => {
    hosts = [{ ...base, id: "h1", name: "fw-1", status: "online", carp_status: "BACKUP", status_detail: null, carp_maintenance_mode: true },
             { ...base, id: "h2", name: "fw-2", status: "online", carp_status: "MASTER", status_detail: null, carp_maintenance_mode: false }];
    render(<HostsPage />);
    await screen.findAllByText("fw-1");
    expect(screen.getAllByText("hosts.carpHandedOver")).toHaveLength(1);        // only the one in maintenance mode
    expect(screen.queryByText("hosts.carpMaintenanceStillMaster")).toBeNull();
  });

  it("says when maintenance mode is on but the firewall is still MASTER (the handover did not take effect)", async () => {
    hosts = [{ ...base, id: "h1", name: "fw-1", status: "online", carp_status: "MASTER", status_detail: null, carp_maintenance_mode: true }];
    render(<HostsPage />);
    expect((await screen.findAllByText("hosts.carpMaintenanceStillMaster")).length).toBeGreaterThan(0);
    expect(screen.queryByText("hosts.carpHandedOver")).toBeNull();
  });

  it("shows no note for a firewall without maintenance mode (also an older server that sends no flag)", async () => {
    hosts = [{ ...base, id: "h1", name: "fw-1", status: "online", carp_status: "BACKUP", status_detail: null }];
    render(<HostsPage />);
    await screen.findAllByText("fw-1");
    expect(screen.queryByText("hosts.carpHandedOver")).toBeNull();
  });
});
