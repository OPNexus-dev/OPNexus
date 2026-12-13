import { describe, expect, it } from "vitest";
import { ipv4InSubnet, leaseToPreset, NetLease } from "@/lib/dhcp";

const lease = (over: Partial<NetLease>): NetLease => ({
  backend: "dnsmasq", interface: "LAN", address: "192.0.2.101", mac: "00:00:5e:00:53:41", vendor: "", hostname: "host-a", expires_at: null, kind: "dynamic", online: null, reservation_ref: null, ...over,
});
const network = { kea_subnets: [{ uuid: "s-1", subnet: "198.51.100.0/24" }, { uuid: "s-2", subnet: "192.0.2.0/25" }] } as never;

describe("leaseToPreset (plan 1.44 WP-18)", () => {
  it("dnsmasq: a host entry with the address, the MAC address and the name of the lease", () => {
    expect(leaseToPreset(lease({}), network)).toEqual({ kind: "dhcp_host", preset: { ip: "192.0.2.101", hwaddr: "00:00:5e:00:53:41", host: "host-a" } });
  });

  it("dnsmasq: a lease without a name gives no host name (the firewall's own form decides)", () => {
    expect(leaseToPreset(lease({ hostname: "" }), network)?.preset).toEqual({ ip: "192.0.2.101", hwaddr: "00:00:5e:00:53:41" });
  });

  it("Kea: a reservation in the subnet the address lies in", () => {
    const taken = leaseToPreset(lease({ backend: "kea", address: "192.0.2.101" }), network);
    expect(taken).toEqual({ kind: "kea_reservation", preset: { subnet: "s-2", ip_address: "192.0.2.101", hw_address: "00:00:5e:00:53:41", hostname: "host-a" } });
    expect(leaseToPreset(lease({ backend: "kea", address: "198.51.100.7", hostname: "" }), network)?.preset.subnet).toBe("s-1");
  });

  it("Kea: an address in none of the subnets gives null (the reservation could not be saved)", () => {
    expect(leaseToPreset(lease({ backend: "kea", address: "203.0.113.9" }), network)).toBeNull();
    expect(leaseToPreset(lease({ backend: "kea", address: "192.0.2.200" }), network)).toBeNull();      // outside the /25
    expect(leaseToPreset(lease({ backend: "kea" }), { kea_subnets: [] } as never)).toBeNull();
  });

  it("ISC: null, its configuration is read only", () => {
    expect(leaseToPreset(lease({ backend: "isc" }), network)).toBeNull();
  });

  it("a lease without a MAC address or without an address gives null", () => {
    expect(leaseToPreset(lease({ mac: "" }), network)).toBeNull();
    expect(leaseToPreset(lease({ address: "" }), network)).toBeNull();
  });
});

describe("ipv4InSubnet", () => {
  it("compares with the prefix length, edges included", () => {
    expect(ipv4InSubnet("192.0.2.0", "192.0.2.0/24")).toBe(true);
    expect(ipv4InSubnet("192.0.2.255", "192.0.2.0/24")).toBe(true);
    expect(ipv4InSubnet("192.0.3.0", "192.0.2.0/24")).toBe(false);
    expect(ipv4InSubnet("192.0.2.127", "192.0.2.0/25")).toBe(true);
    expect(ipv4InSubnet("192.0.2.128", "192.0.2.0/25")).toBe(false);
    expect(ipv4InSubnet("203.0.113.9", "0.0.0.0/0")).toBe(true);
    expect(ipv4InSubnet("192.0.2.5", "192.0.2.5/32")).toBe(true);
    expect(ipv4InSubnet("192.0.2.6", "192.0.2.5/32")).toBe(false);
  });

  it("anything that is no IPv4 address or network is simply not inside", () => {
    for (const [address, cidr] of [["2001:db8::1", "2001:db8::/32"], ["192.0.2.5", "192.0.2.0"], ["192.0.2.5", "192.0.2.0/33"], ["192.0.2.256", "192.0.2.0/24"], ["x", "192.0.2.0/24"], ["192.0.2.5", "192.0.2.0/24/1"], ["192.0.2.5", ""]]) {
      expect(ipv4InSubnet(address, cidr), `${address} in ${cidr}`).toBe(false);
    }
  });
});
