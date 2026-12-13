import { describe, expect, it } from "vitest";
import { NO_LEASE_FILTER, NetLease, filterLeases } from "@/lib/dhcp";

const lease = (over: Partial<NetLease>): NetLease => ({
  backend: "dnsmasq", interface: "LAN", address: "192.0.2.10", mac: "00:00:5e:00:53:01", vendor: "", hostname: "", expires_at: null, kind: "dynamic", online: null, reservation_ref: null, ...over,
});
const rows = [
  lease({ address: "192.0.2.10", hostname: "host-a", mac: "00:00:5e:00:53:01", vendor: "Acme Net" }),
  lease({ address: "192.0.2.20", hostname: "host-b", mac: "00:00:5e:00:53:02", kind: "static", interface: "LAN" }),
  lease({ address: "198.51.100.5", hostname: "", mac: "00:00:5e:00:53:03", interface: "DMZ", backend: "kea" }),
];

describe("filterLeases", () => {
  it("returns everything without a filter", () => expect(filterLeases(rows, NO_LEASE_FILTER)).toHaveLength(3));
  it("filters by interface and by kind", () => {
    expect(filterLeases(rows, { ...NO_LEASE_FILTER, interface: "DMZ" }).map((r) => r.address)).toEqual(["198.51.100.5"]);
    expect(filterLeases(rows, { ...NO_LEASE_FILTER, kind: "static" }).map((r) => r.hostname)).toEqual(["host-b"]);
  });
  it("searches address, MAC address, name and vendor, ignoring case and blanks around the text", () => {
    expect(filterLeases(rows, { ...NO_LEASE_FILTER, text: " HOST-A " })).toHaveLength(1);
    expect(filterLeases(rows, { ...NO_LEASE_FILTER, text: "53:03" }).map((r) => r.interface)).toEqual(["DMZ"]);
    expect(filterLeases(rows, { ...NO_LEASE_FILTER, text: "192.0.2." })).toHaveLength(2);
    expect(filterLeases(rows, { ...NO_LEASE_FILTER, text: "acme" })).toHaveLength(1);
  });
  it("combines the three", () => {
    expect(filterLeases(rows, { interface: "LAN", kind: "static", text: "host" }).map((r) => r.address)).toEqual(["192.0.2.20"]);
    expect(filterLeases(rows, { interface: "DMZ", kind: "static", text: "" })).toEqual([]);
  });
  it("does not modify its input", () => {
    const copy = JSON.stringify(rows);
    filterLeases(rows, { interface: "LAN", kind: "", text: "x" });
    expect(JSON.stringify(rows)).toBe(copy);
  });
});
