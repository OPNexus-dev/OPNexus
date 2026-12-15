import { describe, expect, it } from "vitest";
import de from "@/lib/i18n/de.json";
import en from "@/lib/i18n/en.json";
import { KEA_HA_KEYS, KEA_HA_REASONS, KeaHaFinding, keaHaDetails, keaHaKey } from "@/lib/dhcp";

const f = (id: string, params: Record<string, unknown>): KeaHaFinding => ({ id, severity: "error", passed: false, params });

describe("keaHaDetails", () => {
  it("names the nodes and numbers the server delivered", () => {
    expect(keaHaKey("kea_ha.same_name")).toBe("same_name");
    expect(keaHaDetails(f("kea_ha.same_name", { items: [{ name: "host-a", nodes: ["fw-a", "fw-b"] }] }))).toEqual([["network.dhcp.keaHa.detail.same_name", { name: "host-a", nodes: "fw-a, fw-b" }]]);
    expect(keaHaDetails(f("kea_ha.roles", { primary: 2, standby: 0, peers: 2 }))[0][1]).toEqual({ primary: 2, standby: 0, peers: 2 });
    expect(keaHaDetails(f("kea_ha.enabled_on_one_node", { on: ["fw-a"], off: ["fw-b"] }))[0][1]).toEqual({ on: "fw-a", off: "fw-b" });
    expect(keaHaDetails(f("kea_ha.url_not_a_node", { items: [{ peer: "host-b", url_host: "192.0.2.9" }] }))[0][1]).toEqual({ peer: "host-b", host: "192.0.2.9" });
    expect(keaHaDetails(f("kea_ha.lease_skew", { items: [{ leases: { "fw-a": 120, "fw-b": 80 } }] }))[0][1]).toEqual({ leases: "fw-a: 120, fw-b: 80" });
    expect(keaHaDetails(f("kea_ha.peers_differ", { nodes: { "fw-a": 2, "fw-b": 1 } }))[0][1]).toEqual({ nodes: "fw-a: 2, fw-b: 1" });
  });
  it("names the port, the Control Agent address and the node whose Kea is not running", () => {
    expect(keaHaDetails(f("kea_ha.peer_port_is_ctrl_agent", { port: 8000, count: 1, peers: ["host-a"] }))).toEqual([["network.dhcp.keaHa.detail.peer_port_is_ctrl_agent", { port: 8000, peers: "host-a" }]]);
    expect(keaHaDetails(f("kea_ha.ctrl_agent_not_loopback", { items: [{ node: "fw-b", host: "0.0.0.0" }] }))).toEqual([["network.dhcp.keaHa.detail.ctrl_agent_not_loopback", { node: "fw-b", host: "0.0.0.0" }]]);
    expect(keaHaDetails(f("kea_ha.partner_not_running", { items: [{ node: "fw-b", state: "stopped" }, { node: "fw-c", state: "disabled" }] }))).toEqual([
      ["network.dhcp.keaHa.detail.partner_not_running_stopped", { node: "fw-b" }], ["network.dhcp.keaHa.detail.partner_not_running_disabled", { node: "fw-c" }]]);
  });
  it("has no detail line for a check that needs none, and survives a broken answer", () => {
    expect(keaHaDetails(f("kea_ha.enabled_without_kea", {}))).toEqual([]);
    expect(keaHaDetails(f("kea_ha.lease_skew", {}))[0][1]).toEqual({ leases: "" });
    expect(keaHaDetails(f("kea_ha.same_name", { items: "x" }))).toEqual([]);
  });
});

describe("texts", () => {
  type Tree = { [key: string]: string | Tree };
  const tree = (catalog: unknown) => (catalog as { network: { dhcp: { keaHa: Tree } } }).network.dhcp.keaHa;
  for (const [name, catalog] of [["en", en], ["de", de]] as const) {
    it(`${name}: every check, reason and detail the card builds has a text`, () => {
      const k = tree(catalog);
      for (const key of KEA_HA_KEYS) expect(Object.keys((k.checks as Tree)[key] as Tree).sort(), key).toEqual(["text", "title"]);
      for (const key of KEA_HA_REASONS) expect(typeof (k.reason as Tree)[key], key).toBe("string");
      expect(typeof (k.reason as Tree).unknown).toBe("string");
      for (const key of ["single_peer", "roles", "name_not_in_peers", "same_name", "peers_differ", "enabled_on_one_node", "url_not_a_node", "lease_skew",
        "peer_port_is_ctrl_agent", "ctrl_agent_not_loopback", "partner_not_running_stopped", "partner_not_running_disabled"]) expect(typeof (k.detail as Tree)[key], key).toBe("string");
      for (const key of ["primary", "standby", "other"]) expect(typeof (k.role as Tree)[key], key).toBe("string");
      // same_name: the cause (an explicit server name together with the config sync) and the remedy (leave it empty)
      const sameName = String(((k.checks as Tree).same_name as Tree).text);
      expect(sameName).toMatch(name === "en" ? /explicitly.*empty/ : /ausdrücklich.*leer/);
    });
  }
  it("the German texts speak to the reader in the Du form", () => {
    expect(JSON.stringify(tree(de))).not.toMatch(/\bSie\b|\bIhre?\b/);
  });
});
