import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { HostNetwork, NetInterface } from "@/lib/api";

// GitHub issue #9: hide unassigned interfaces (remembered in the browser, with the number of hidden ones) and sort by clicking a column header.
vi.mock("next/navigation", () => ({ useParams: () => ({ tab: "interfaces" }) }));
const language = {
  language: "en", locale: "en-GB", setLanguage: () => {},
  t: (key: string, p?: Record<string, string | number>) => (p ? `${key} ${Object.values(p).join("|")}` : key), ts: (s: string) => s,
  errorMessage: (_e: unknown, fallback = "common.requestFailed") => fallback,
};
// The wide layout (a real table with column headers); without this jsdom gets the phone cards.
vi.mock("@/lib/useBreakpoint", () => ({ useBreakpoint: () => "desktop" }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => language }));
let network: HostNetwork;
vi.mock("@/components/network/NetworkContext", () => ({ useReadyNetwork: () => ({ network, hostId: "h1", readOnly: false, reloadKey: 0, onChange: vi.fn() }) }));

import NetworkPage from "../[tab]/page";

const KEY = "opnexus-network-hide-unassigned";
const iface = (device: string, identifier: string | null, extra: Partial<NetInterface> = {}): NetInterface => ({
  device, identifier, description: identifier ? identifier.toUpperCase() : "Unassigned Interface", status: "up", enabled: true, is_physical: true, mtu: null, mac: null,
  media: null, vlan_tag: null, vlan_parent: null, ipv4_type: null, ipv6_type: null, addresses: [], assigned: !!identifier, is_management: false, pending_action: null, ...extra,
});
const inventory = (interfaces: NetInterface[]) => ({ interfaces, can_configure_interfaces: false } as unknown as HostNetwork);
const devices = () => screen.getAllByRole("rowheader").map((c) => c.textContent);

beforeEach(() => {
  localStorage.clear();
  network = inventory([
    iface("igc10", "opt2", { addresses: [{ address: "fe80::1/64", vhid: null, carp_status: null }, { address: "10.0.0.2/24", vhid: null, carp_status: null }] }),
    iface("igc2", "opt1", { enabled: false, status: "down", addresses: [{ address: "10.0.0.10/24", vhid: null, carp_status: null }] }),
    iface("enc0", null),
    iface("pflog0", null),
  ]);
});
afterEach(cleanup);

describe("Network > Interfaces", () => {
  const toggle = () => screen.getByRole("checkbox", { name: "network.hideUnassigned" });

  it("shows everything until the switch is set, then hides only devices without an identifier and says how many", () => {
    render(<NetworkPage />);
    expect(devices()).toEqual(["igc10", "igc2", "enc0", "pflog0"]);
    expect(toggle()).not.toBeChecked();
    fireEvent.click(toggle());
    // The disabled but assigned igc2 stays.
    expect(devices()).toEqual(["igc10", "igc2"]);
    expect(screen.getByRole("status")).toHaveTextContent("network.hiddenCount 2");
    expect(localStorage.getItem(KEY)).toBe("1");
  });

  it("remembers the choice and can be switched back", () => {
    localStorage.setItem(KEY, "1");
    render(<NetworkPage />);
    expect(toggle()).toBeChecked();
    expect(devices()).toEqual(["igc10", "igc2"]);
    fireEvent.click(toggle());
    expect(devices()).toHaveLength(4);
    expect(localStorage.getItem(KEY)).toBe("0");
  });

  it("never hides the interface OPNexus reaches the firewall on", () => {
    localStorage.setItem(KEY, "1");
    network = inventory([iface("wg0", null, { is_management: true }), iface("enc0", null)]);
    render(<NetworkPage />);
    expect(devices()).toEqual(["wg0network.management"]);
    expect(screen.getByRole("status")).toHaveTextContent("network.hiddenCount 1");
  });

  it("offers no switch when nothing is unassigned", () => {
    network = inventory([iface("igc0", "wan")]);
    render(<NetworkPage />);
    expect(screen.queryByRole("checkbox")).toBeNull();
  });

  it("sorts by a click on a header, naturally by device and by value for addresses, with aria-sort", () => {
    render(<NetworkPage />);
    const header = () => screen.getByRole("columnheader", { name: "network.col.device" });
    const button = screen.getByRole("button", { name: "network.col.device" });
    expect(header()).toHaveAttribute("aria-sort", "none");
    fireEvent.click(button);
    expect(header()).toHaveAttribute("aria-sort", "ascending");
    expect(devices()).toEqual(["enc0", "igc2", "igc10", "pflog0"]);
    fireEvent.click(button);
    expect(header()).toHaveAttribute("aria-sort", "descending");
    expect(devices()).toEqual(["pflog0", "igc10", "igc2", "enc0"]);
    fireEvent.click(button);
    expect(header()).toHaveAttribute("aria-sort", "none");
    expect(devices()).toEqual(["igc10", "igc2", "enc0", "pflog0"]);
    // Link-local is skipped: 10.0.0.2 (igc10) before 10.0.0.10 (igc2); rows without an address last.
    fireEvent.click(screen.getByRole("button", { name: "network.col.addresses" }));
    expect(devices()).toEqual(["igc10", "igc2", "enc0", "pflog0"]);
    fireEvent.click(screen.getByRole("button", { name: "network.col.addresses" }));
    expect(devices()).toEqual(["igc2", "igc10", "enc0", "pflog0"]);
  });
});
