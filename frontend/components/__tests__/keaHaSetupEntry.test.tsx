import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { HostNetwork } from "@/lib/api";
import type { DhcpServices, KeaHaNode } from "@/lib/dhcp";

// 1.45 K2: the entry "Set up HA" on the Kea HA card: only while HA is off, for a role that may run changes, never on a read-only page.
const held = vi.hoisted(() => ({ operate: true }));
const getKeaHa = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: { getKeaHa: (...a: unknown[]) => getKeaHa(...a), me: () => Promise.resolve({ authenticated: true, permissions: [] }) },
}));
vi.mock("@/lib/usePermissions", () => ({ useHolds: () => held.operate }));
vi.mock("@/components/network/DhcpKeaHaSetup", () => ({ DhcpKeaHaSetupButton: () => <div data-testid="kea-setup-entry" />, DhcpKeaHaSetup: () => null }));
vi.mock("@/components/network/HaSyncNow", () => ({ HaSyncNow: () => null }));
vi.mock("@/components/network/DhcpKeaHaState", () => ({ DhcpKeaHaState: () => null }));

import { DhcpKeaHa } from "@/components/network/DhcpKeaHa";

const state = { installed: true, enabled: true, running: true, interfaces: [] };
const services = { backend: "kea", dnsmasq: state, kea: state, isc: state, unavailable: [] } as DhcpServices;
const network = { host_id: "h1", host_name: "fw" } as unknown as HostNetwork;
const node = (enabled: boolean): KeaHaNode => ({ host_id: "h1", status: "ok", findings: [], kea_ha: { enabled, this_server_name_effective: "fw", explicit_name: false, peers: [] } });

beforeEach(() => {
  getKeaHa.mockReset();
  held.operate = true;
});

describe("the entry of the HA assistant on the Kea HA card", () => {
  it("is there while HA is off and the role may operate", async () => {
    getKeaHa.mockResolvedValue(node(false));
    render(<DhcpKeaHa network={network} onChange={vi.fn()} readOnly={false} services={services} />);
    expect(await screen.findByTestId("kea-setup-entry")).toBeInTheDocument();
  });

  it("is not there when HA is on, for a role that may not operate, or on a read-only page", async () => {
    getKeaHa.mockResolvedValue(node(true));
    const on = render(<DhcpKeaHa network={network} onChange={vi.fn()} readOnly={false} services={services} />);
    await screen.findByTestId("dhcp-kea-ha-settings");
    expect(screen.queryByTestId("kea-setup-entry")).toBeNull();
    on.unmount();
    getKeaHa.mockResolvedValue(node(false));
    held.operate = false;
    const noRight = render(<DhcpKeaHa network={network} onChange={vi.fn()} readOnly={false} services={services} />);
    await screen.findByText("network.dhcp.keaHa.off");
    expect(screen.queryByTestId("kea-setup-entry")).toBeNull();
    noRight.unmount();
    held.operate = true;
    render(<DhcpKeaHa network={network} onChange={vi.fn()} readOnly services={services} />);
    await screen.findByText("network.dhcp.keaHa.off");
    expect(screen.queryByTestId("kea-setup-entry")).toBeNull();
  });
});
