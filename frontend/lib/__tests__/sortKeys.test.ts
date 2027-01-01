import { describe, expect, it } from "vitest";
import { Column, sortRows } from "@/components/ui/DataTable";
import { addressSortValue, ipSortKey, macSortValue } from "@/lib/sortKeys";

const columns: Column<{ v: string }>[] = [{ key: "v", header: "V", priority: "primary", sortable: true, sortValue: (r) => addressSortValue(r.v), cell: (r) => r.v }];
const sorted = (values: string[], dir: "asc" | "desc" = "asc", locale = "en-GB") => sortRows(values.map((v) => ({ v })), columns, { key: "v", dir }, locale).map((r) => r.v);

describe("address sort keys", () => {
  it("orders IPv4 addresses by value and IPv4 before IPv6", () => {
    expect(sorted(["10.0.0.10/24", "2001:db8::1/64", "10.0.0.2/24", "9.255.255.255/32"])).toEqual(["9.255.255.255/32", "10.0.0.2/24", "10.0.0.10/24", "2001:db8::1/64"]);
  });

  it("orders IPv6 by value, not by its digit runs, in both languages", () => {
    const addresses = ["2001:db8::100/64", "2001:db8::a/64", "2001:db8::9/64", "2001:DB8::1:0/64", "2001:db8:0:0:0:0:0:1"];
    const expected = ["2001:db8:0:0:0:0:0:1", "2001:db8::9/64", "2001:db8::a/64", "2001:db8::100/64", "2001:DB8::1:0/64"];
    expect(sorted(addresses)).toEqual(expected);
    expect(sorted(addresses, "asc", "de-DE")).toEqual(expected);
    expect(sorted(addresses, "desc")).toEqual([...expected].reverse());
  });

  it("puts the wider of two networks at one address first", () => {
    expect(sorted(["10.0.0.0/24", "10.0.0.0/8", "0.0.0.0/0"])).toEqual(["0.0.0.0/0", "10.0.0.0/8", "10.0.0.0/24"]);
  });

  it("reads an embedded IPv4 tail and a zone", () => {
    expect(ipSortKey("::ffff:192.0.2.1")).toBe(ipSortKey("::ffff:c000:201"));
    expect(ipSortKey("fe80::1%igc0/64")).toBe(ipSortKey("fe80::1/64"));
  });

  it("is null for names and malformed input, which then sort as text after the addresses; empty sorts last", () => {
    for (const text of ["WAN_GW", "dynamic", "300.1.1.1", "1::2::3", "1:2:3", "igc0.10", ""]) expect(ipSortKey(text)).toBeNull();
    expect(sorted(["", "gw10", "192.0.2.1", "gw2"])).toEqual(["192.0.2.1", "gw2", "gw10", ""]);
    expect(sorted(["", "gw10", "gw2"], "desc")).toEqual(["gw10", "gw2", ""]);
  });
});

describe("MAC sort key", () => {
  const macs: Column<{ v: string }>[] = [{ key: "v", header: "V", priority: "primary", sortable: true, sortValue: (r) => macSortValue(r.v), cell: (r) => r.v }];
  it("orders by value, not by digit runs, whatever the case and the separators", () => {
    const rows = ["00:00:5E:00:53:1A", "00:00:5e:00:53:09", "00-00-5e-00-53-0a", "", "00:00:5e:00:53:100"].map((v) => ({ v }));
    expect(sortRows(rows, macs, { key: "v", dir: "asc" }, "en-GB").map((r) => r.v)).toEqual(["00:00:5e:00:53:09", "00-00-5e-00-53-0a", "00:00:5e:00:53:100", "00:00:5E:00:53:1A", ""]);
    expect(macSortValue("")).toBeNull();
  });
});
