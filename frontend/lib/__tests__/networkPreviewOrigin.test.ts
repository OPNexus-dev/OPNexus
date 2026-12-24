import { describe, expect, it } from "vitest";
import { withoutOrigin } from "@/lib/networkPreview";

const peers = (hosts: string) => ({ code: "cluster_peers", params: { hosts } });

describe("withoutOrigin (RV33)", () => {
  it("drops the cluster hint when only the firewall the dialog came from is named", () => {
    expect(withoutOrigin([peers("fw-a")], [{ name: "fw-a" }])).toEqual([]);
  });
  it("keeps the other partners of a cluster of three in the hint", () => {
    expect(withoutOrigin([peers("fw-a, fw-c")], [{ name: "fw-a" }])).toEqual([peers("fw-c")]);
  });
  it("leaves every other warning and a dialog without origin alone", () => {
    const other = { code: "default_route", params: {} };
    expect(withoutOrigin([other, peers("fw-a")], [{ name: "fw-a" }])).toEqual([other]);
    expect(withoutOrigin([peers("fw-a")], undefined)).toEqual([peers("fw-a")]);
    expect(withoutOrigin([{ code: "cluster_peers_setting", params: { hosts: "fw-z" } }], [{ name: "fw-a" }])).toHaveLength(1);
  });
});
