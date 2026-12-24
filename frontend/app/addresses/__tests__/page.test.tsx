import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import { forgetPermissions } from "@/lib/usePermissions";
import type { AddressSearch } from "@/lib/addresses";
import { hitHref } from "@/lib/addresses";

// The address overview (1.44 Phase 2, P2-11): the search runs on "Search" (not per keystroke: showing personal data is audited), the MAC column and
// the live lease action exist only with hosts.leases, and the live lease answer is gone when the page is left.
let held: string[];
let query = "";
const searchAddresses = vi.fn();
const searchAddressLeases = vi.fn();
vi.mock("next/navigation", () => ({ useSearchParams: () => new URLSearchParams(query) }));      // query: the query string, e.g. "q=host-a"
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: true }),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw-a", enabled: true }]),
    searchAddresses: (...a: unknown[]) => searchAddresses(...a),
    searchAddressLeases: (...a: unknown[]) => searchAddressLeases(...a),
    getAddressConflicts: () => Promise.resolve({ conflicts: [{ id: "dns.name_collision", severity: "warning", host_ids: ["h1"], params: { host: "fw-a", name: "host-a.example.test", reservation_address: "192.0.2.20", override_address: "192.0.2.99" } }], personal_data_included: true, sources: [] }),
    getFreeAddresses: vi.fn(),
    getKnownNetworks: () => Promise.resolve({ networks: [] }),
  },
}));

import AddressesPage from "../page";

const hit = (over = {}) => ({ address: "192.0.2.20", mac: null, name: "host-a", description: "", host_id: "h1", host_name: "fw-a", source: "kea_reservation", object_ref: "k1", ...over });
const answer = (over: Partial<AddressSearch> = {}): AddressSearch => ({ hits: [hit() as never], truncated: false, personal_data_included: false, sources: [], ...over });

beforeEach(() => {
  forgetPermissions();
  setViewport(1440);
  searchAddresses.mockReset();
  searchAddressLeases.mockReset();
  query = "";
});

describe("the address page", () => {
  it("searches on Search, not on every keystroke, and says when personal data is left out", async () => {
    held = ["hosts.read"];
    searchAddresses.mockResolvedValue(answer());
    render(<AddressesPage />);
    const input = screen.getByLabelText("addresses.search.label");
    fireEvent.change(input, { target: { value: "192.0.2.20" } });
    fireEvent.change(input, { target: { value: "192.0.2.2" } });
    expect(searchAddresses).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: /addresses.search.button/ }));
    await waitFor(() => expect(searchAddresses).toHaveBeenCalledWith("192.0.2.2"));
    expect(await screen.findByTestId("addresses-no-personal")).toBeInTheDocument();
    expect(screen.queryByText("addresses.col.mac")).toBeNull();
  });

  it("does not search for less than two characters", () => {
    held = ["hosts.read"];
    render(<AddressesPage />);
    fireEvent.change(screen.getByLabelText("addresses.search.label"), { target: { value: "1" } });
    expect(screen.getByRole("button", { name: /addresses.search.button/ })).toBeDisabled();
  });

  it("shows the MAC column with hosts.leases and nothing about hidden data", async () => {
    held = ["hosts.read", "hosts.leases"];
    searchAddresses.mockResolvedValue(answer({ personal_data_included: true, hits: [hit({ mac: "00:00:5e:00:53:01" }) as never] }));
    query = "q=host-a";
    render(<AddressesPage />);
    await waitFor(() => expect(searchAddresses).toHaveBeenCalledWith("host-a"));      // a link from the palette starts the search once
    expect(await screen.findByText("00:00:5e:00:53:01")).toBeInTheDocument();
    expect(screen.queryByTestId("addresses-no-personal")).toBeNull();
  });

  it("lists the conflicts as hints with their values", async () => {
    held = ["hosts.read"];
    render(<AddressesPage />);
    const row = await screen.findByTestId("addresses-conflict");
    expect(row).toHaveTextContent("addresses.conflicts.dns_name_collision");
  });

  it("asks for the live leases only on the row action, and drops the answer when the page is left", async () => {
    held = ["hosts.read", "hosts.leases"];
    searchAddresses.mockResolvedValue(answer({ personal_data_included: true }));
    searchAddressLeases.mockResolvedValue({ hits: [{ host_id: "h1", host_name: "fw-a", lease: { backend: "dnsmasq", interface: "LAN", address: "192.0.2.20", mac: "00:00:5e:00:53:01", vendor: "", hostname: "host-a", expires_at: null, kind: "dynamic", online: null, reservation_ref: null } }], truncated: false, unavailable: [], throttled: [] });
    query = "q=192.0.2.20";
    const view = render(<AddressesPage />);
    await screen.findByText("host-a");
    expect(searchAddressLeases).not.toHaveBeenCalled();
    fireEvent.click(await screen.findByRole("button", { name: "addresses.leases.search" }));
    await waitFor(() => expect(searchAddressLeases).toHaveBeenCalledWith("192.0.2.20", ["h1"]));
    expect(await screen.findByTestId("addresses-leases")).toBeInTheDocument();
    view.unmount();
    expect(screen.queryByTestId("addresses-leases")).toBeNull();
  });

  it("offers no live lease action without hosts.leases", async () => {
    held = ["hosts.read"];
    searchAddresses.mockResolvedValue(answer());
    query = "q=192.0.2.20";
    render(<AddressesPage />);
    await screen.findByText("host-a");
    expect(screen.queryByRole("button", { name: "addresses.leases.search" })).toBeNull();
  });
});

describe("hitHref", () => {
  it("points to the page of the object, narrowed to its firewall", () => {
    expect(hitHref(hit({ source: "kea_reservation" }) as never)).toBe("/network/dhcp/assignments?host=h1");
    expect(hitHref(hit({ source: "dnsmasq_host" }) as never)).toBe("/network/dhcp/assignments?host=h1");
    expect(hitHref(hit({ source: "isc_staticmap" }) as never)).toBe("/network/dhcp/assignments?host=h1");
    expect(hitHref(hit({ source: "dns_override", name: "host-a.example.test" }) as never)).toBe("/network/dns?host=h1&q=host-a.example.test");
    expect(hitHref(hit({ source: "nat_target", host_id: null, object_ref: "one-to-one:r1" }) as never)).toBe("/nat?type=one-to-one&rule=r1");
    expect(hitHref(hit({ source: "firewall" }) as never)).toBe("/hosts/h1");
  });
});
