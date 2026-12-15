import { describe, expect, it } from "vitest";
import type { HaSyncPreview } from "@/lib/haSync";
import { DEFAULT_PEER_PORT, SetupNode, extraPeers, heldPeers, keptPeers, peerUrlValid, peersMatch, proposePeers, reusedPeers, resolveAddresses, setupBlocked, setupChecks, setupItems, urlPort } from "@/lib/keaHaSetup";

// 1.45 K2: the pure parts of the assistant "Set up HA": the prerequisite check, the peer proposal and the rows of the batch (documentation addresses only).
const ha = (over: Record<string, unknown> = {}) => ({ enabled: false, this_server_name_effective: "fw-a", explicit_name: false, peers: [], ctrl_host: "127.0.0.1", ctrl_port: 8000, ctrl_enabled: true, kea_state: "running", ...over });
const node = (name: string, address: string, over: Partial<SetupNode> = {}): SetupNode => ({
  hostId: name, hostName: name, keaName: name, version: "26.7.10", interfaces: ["lan", "wan"], address, keaInstalled: true, dnsmasqDhcp: false, ha: ha() as SetupNode["ha"], ...over,
});
const sync = (over: Partial<HaSyncPreview> = {}): HaSyncPreview => ({
  token: "t", item: "kea", service: "kea-dhcp", host_id: "a", host_name: "fw-a", receivers: ["fw-b"], ticked: ["kea"], risks: [], warnings: [], blocks: [], requires_acknowledgement: true, can_execute: true, ...over,
});
const A = node("fw-a", "198.18.30.2");
const B = node("fw-b", "198.18.30.3");
const peers = proposePeers([A, B]);
const state = (checks: ReturnType<typeof setupChecks>, id: string) => checks.find((c) => c.id === id)!.state;

describe("proposePeers", () => {
  it("names the peers like the host names, primary first, with the node address and a port that is not the Control Agent's", () => {
    expect(peers).toEqual([
      { name: "fw-a", role: "primary", url: `http://198.18.30.2:${DEFAULT_PEER_PORT}/` },
      { name: "fw-b", role: "standby", url: `http://198.18.30.3:${DEFAULT_PEER_PORT}/` },
    ]);
    expect(DEFAULT_PEER_PORT).not.toBe(8000);
  });
  it("brackets an IPv6 address", () => {
    expect(proposePeers([node("a", "2001:db8::1"), B])[0].url).toBe("http://[2001:db8::1]:8001/");
  });
});

describe("proposePeers with the real host names (1.45 rc1 finding)", () => {
  it("names the peers like the host names of the firewalls, not like OPNexus calls them", () => {
    const real = proposePeers([node("test-fw-1", "198.18.30.2", { keaName: "OPNsense" }), node("test-fw-2", "198.18.30.3", { keaName: "OPNsense02" })]);
    expect(real.map((p) => p.name)).toEqual(["OPNsense", "OPNsense02"]);
  });
  it("falls back to the OPNexus name only while the host name is unknown", () => {
    expect(proposePeers([node("test-fw-1", "198.18.30.2", { keaName: null }), B]).map((p) => p.name)).toEqual(["test-fw-1", "fw-b"]);
  });
});

describe("peer URLs", () => {
  it("reads the port and judges a URL the way the server does (http or https, a host, a port, no blank)", () => {
    expect(urlPort("http://198.18.30.2:8001/")).toBe(8001);
    expect(urlPort("http://fw-a/")).toBeNull();
    expect(peerUrlValid("http://198.18.30.2:8001/")).toBe(true);
    expect(peerUrlValid("https://fw-a.example.test:8001")).toBe(true);
    for (const bad of ["198.18.30.2:8001", "http://198.18.30.2/", "http://u@198.18.30.2:8001/", "http://198.18.30.2:99999/", "http://198.18.30.2:8001/ x", "ftp://198.18.30.2:8001/"]) expect(peerUrlValid(bad), bad).toBe(false);
  });
});

describe("setupChecks", () => {
  it("passes for two equal nodes with Kea in the sync", () => {
    const checks = setupChecks([A, B], peers, sync());
    expect(checks.map((c) => c.state)).toEqual(Array(9).fill("ok"));
    expect(setupBlocked(checks)).toBe(false);
  });

  it("fails for a different firmware, different interface names and a missing Kea, and names what differs", () => {
    const checks = setupChecks([A, node("fw-b", "198.18.30.3", { version: "26.7.9", interfaces: ["lan", "opt1"], keaInstalled: false })], peers, sync());
    expect(state(checks, "firmware")).toBe("fail");
    expect(checks.find((c) => c.id === "firmware")!.params).toEqual({ a: "26.7.10", b: "26.7.9" });
    expect(checks.find((c) => c.id === "interfaces")!.params.names).toBe("wan, opt1");
    expect(checks.find((c) => c.id === "kea")!.params.hosts).toBe("fw-b");
    expect(setupBlocked(checks)).toBe(true);
  });

  it("fails when this node is not the source of the sync or Kea has no receiver, and the server's blocks decide it", () => {
    expect(state(setupChecks([A, B], peers, sync({ can_execute: false, blocks: [{ code: "hasync_not_source", params: {} }] })), "sync")).toBe("fail");
  });

  it("fails for an own server name, a peer name that is not the host name, a peer on the Control Agent port and dnsmasq DHCP", () => {
    expect(state(setupChecks([node("fw-a", "198.18.30.2", { ha: ha({ explicit_name: true }) as SetupNode["ha"] }), B], peers, sync()), "names")).toBe("fail");
    expect(state(setupChecks([A, B], [{ ...peers[0], name: "other" }, peers[1]], sync()), "names")).toBe("fail");
    expect(state(setupChecks([A, B], [{ ...peers[0], url: "http://198.18.30.2:8000/" }, peers[1]], sync()), "port")).toBe("fail");
    expect(state(setupChecks([A, node("fw-b", "198.18.30.3", { dnsmasqDhcp: true })], peers, sync()), "dnsmasq")).toBe("fail");
  });

  it("names check: OK with the real host names even when OPNexus uses other names, and says that they differ", () => {
    const a = node("test-fw-1", "198.18.30.2", { keaName: "OPNsense" });
    const b = node("test-fw-2", "198.18.30.3", { keaName: "OPNsense02" });
    const check = setupChecks([a, b], proposePeers([a, b]), sync()).find((c) => c.id === "names")!;
    expect(check).toMatchObject({ state: "ok", params: { differs: "test-fw-1: OPNsense; test-fw-2: OPNsense02" } });
  });

  it("names check: a host name that cannot be read is unknown, never OK, and does not stop the assistant", () => {
    const a = node("fw-a", "198.18.30.2", { keaName: null });
    const checks = setupChecks([a, B], proposePeers([a, B]), sync());
    expect(checks.find((c) => c.id === "names")).toMatchObject({ state: "unknown", params: { reason: "hostname", hosts: "fw-a" } });
    expect(setupBlocked(checks)).toBe(false);
  });

  it("names check: two firewalls with the same host name stop the assistant, and peers that do not carry the host names fail", () => {
    const a = node("fw-a", "198.18.30.2", { keaName: "OPNsense" });
    const b = node("fw-b", "198.18.30.3", { keaName: "OPNsense" });
    expect(setupChecks([a, b], proposePeers([a, b]), sync()).find((c) => c.id === "names")).toMatchObject({ state: "fail", params: { reason: "same", name: "OPNsense" } });
    const c = node("fw-a", "198.18.30.2", { keaName: "OPNsense" });
    expect(setupChecks([c, B], proposePeers([c, B]).map((p) => ({ ...p, name: "fw-a" })) as typeof peers, sync()).find((x) => x.id === "names")).toMatchObject({ state: "fail", params: { reason: "mismatch" } });
  });

  it("sync check: without a receiver the text has no partner list (no empty brackets)", () => {
    expect(setupChecks([A, B], peers, sync({ can_execute: false, receivers: [] })).find((c) => c.id === "sync")).toMatchObject({ state: "fail", params: { reason: "none" } });
    expect(setupChecks([A, B], peers, sync({ can_execute: false, receivers: ["fw-b"] })).find((c) => c.id === "sync")).toMatchObject({ state: "fail", params: { reason: "partners", partners: "fw-b" } });
  });

  it("fails when HA is on already or other peers exist, and accepts exactly the two peers that are already saved", () => {
    expect(setupChecks([node("fw-a", "198.18.30.2", { ha: ha({ enabled: true }) as SetupNode["ha"] }), B], peers, sync()).find((c) => c.id === "existing")).toMatchObject({ state: "fail", params: { reason: "on" } });
    const other = ha({ peers: [{ name: "x", role: "primary", url_host: "192.0.2.9", url_port: 8001 }] }) as SetupNode["ha"];
    expect(setupChecks([node("fw-a", "198.18.30.2", { ha: other }), B], peers, sync()).find((c) => c.id === "existing")).toMatchObject({ state: "fail", params: { reason: "peers" } });
    const same = ha({ peers: [{ name: "FW-A", role: "primary", url_host: "198.18.30.2", url_port: 8001 }, { name: "fw-b", role: "standby", url_host: "198.18.30.3", url_port: 8001 }] }) as SetupNode["ha"];
    expect(peersMatch(same, peers)).toBe(true);
    expect(state(setupChecks([node("fw-a", "198.18.30.2", { ha: same }), B], peers, sync()), "existing")).toBe("ok");
  });

  it("never treats what could not be read as fine: it is unknown, and unknown does not stop the assistant (the server judges again)", () => {
    const checks = setupChecks([node("fw-a", "198.18.30.2", { version: null, interfaces: null, keaInstalled: null, dnsmasqDhcp: null, ha: null }), B], peers, null);
    for (const id of ["firmware", "interfaces", "kea", "sync", "names", "dnsmasq", "existing"]) expect(state(checks, id), id).toBe("unknown");
    expect(setupBlocked(checks)).toBe(false);
  });
});

describe("peers left over on a firewall with HA off (F-1 of live test K1)", () => {
  const stored = (name: string, role: string, host: string, uuid: string) => ({ uuid, name, role, url_host: host, url_port: 8001 });
  const withStored = (list: ReturnType<typeof stored>[] | null) => node("fw-a", "198.18.30.2", { ha: ha({ stored_peers: list }) as SetupNode["ha"] });
  const existing = (list: ReturnType<typeof stored>[] | null) => setupChecks([withStored(list), B], peers, sync()).find((c) => c.id === "existing")!;

  it("reads the stored rows with HA off, the peers with HA on, and null when they could not be read", () => {
    expect(heldPeers(ha({ stored_peers: [stored("x", "primary", "192.0.2.1", "u")] }) as SetupNode["ha"])?.[0].uuid).toBe("u");
    expect(heldPeers(ha({ stored_peers: null }) as SetupNode["ha"])).toBeNull();
    expect(heldPeers(ha({ peers: [{ name: "p", role: "primary", url_host: "h", url_port: 1 }] }) as SetupNode["ha"])?.[0]).toMatchObject({ name: "p", uuid: "" });
    expect(heldPeers(null)).toBeNull();
  });

  it("fails and names every stored peer when one of them has another name than the proposal, accepts the same names and says unknown when unreadable", () => {
    expect(existing([stored("old", "primary", "192.0.2.5", "u1")])).toMatchObject({ state: "fail", params: { reason: "peers", host: "fw-a", peers: "old (primary, 192.0.2.5:8001)" } });
    expect(existing([stored("FW-A", "standby", "192.0.2.5", "u1")])).toMatchObject({ state: "ok", params: { host: "fw-a", reuse: "fw-a" } });
    expect(existing([])).toMatchObject({ state: "ok", params: {} });
    expect(existing(null).state).toBe("unknown");
    expect(extraPeers([stored("a", "primary", "h", "u")], peers)).toHaveLength(1);
  });

  it("changes a stored peer of the same name (with its uuid), adds the missing one, and writes no row for one that is exactly right", () => {
    const rows = setupItems(peers, false, [stored("FW-A", "standby", "192.0.2.5", "u1")]);
    expect(rows.map((r) => `${r.kind}:${r.action}:${r.uuid ?? ""}:${r.fields.name ?? ""}`)).toEqual(["kea_peer:set:u1:fw-a", "kea_peer:add::fw-b", "kea_settings:set::"]);
    expect(setupItems(peers, false, [stored("fw-a", "primary", "198.18.30.2", "u1"), stored("fw-b", "standby", "198.18.30.3", "u2")]).map((r) => r.kind)).toEqual(["kea_settings"]);
  });
});

describe("setupItems", () => {
  it("is the two peers and, LAST, the switch HA on; peers that are saved already are not added again", () => {
    expect(setupItems(peers, false)).toEqual([
      { kind: "kea_peer", action: "add", fields: { name: "fw-a", role: "primary", url: "http://198.18.30.2:8001/" } },
      { kind: "kea_peer", action: "add", fields: { name: "fw-b", role: "standby", url: "http://198.18.30.3:8001/" } },
      { kind: "kea_settings", action: "set", fields: { "ha.enabled": "1" } },
    ]);
    expect(setupItems(peers, true)).toEqual([{ kind: "kea_settings", action: "set", fields: { "ha.enabled": "1" } }]);
  });
});


describe("the address of each peer (1.45 rc2, F-C)", () => {
  // `address` is what resolveAddresses fills from the interfaces Kea serves; the management address of a firewall is never used
  const withAddrs = (name: string, served: string[] | null, addrs: Record<string, string>) => node(name, "", { served, addrs });

  it("uses the own address on the interface Kea serves on both nodes", () => {
    const [a, b] = resolveAddresses([withAddrs("fw-a", ["lan"], { lan: "198.18.30.2", wan: "203.0.113.2" }), withAddrs("fw-b", ["lan"], { lan: "198.18.30.3", wan: "203.0.113.3" })]);
    expect([a.address, b.address]).toEqual(["198.18.30.2", "198.18.30.3"]);
  });

  it("gives a partner on which Kea serves no interface yet the address on the interface of the other node: both nodes consistent", () => {
    const [a, b] = resolveAddresses([withAddrs("fw-a", ["lan"], { lan: "198.18.30.2", wan: "203.0.113.2" }), withAddrs("fw-b", [], { lan: "198.18.30.3", wan: "203.0.113.3" })]);
    expect([a.address, b.address]).toEqual(["198.18.30.2", "198.18.30.3"]);
    // the same from the other side (the assistant started on the node without Kea)
    const [c, d] = resolveAddresses([withAddrs("fw-b", [], { lan: "198.18.30.3", wan: "203.0.113.3" }), withAddrs("fw-a", ["lan"], { lan: "198.18.30.2", wan: "203.0.113.2" })]);
    expect([c.address, d.address]).toEqual(["198.18.30.3", "198.18.30.2"]);
  });

  it("leaves the address empty when it cannot be determined (no served interface anywhere, or only a CARP address), the URL empty and the check unknown", () => {
    const [a, b] = resolveAddresses([withAddrs("fw-a", [], { lan: "198.18.30.2" }), withAddrs("fw-b", null, { lan: "198.18.30.3" })]);
    expect([a.address, b.address]).toEqual(["", ""]);
    const p = proposePeers([a, b]);
    expect(p.map((x) => x.url)).toEqual(["", ""]);
    const checks = setupChecks([a, b], p, sync());
    expect(checks.find((c) => c.id === "addresses")).toMatchObject({ state: "unknown", params: { reason: "address", hosts: "fw-a, fw-b" } });
    expect(setupBlocked(checks)).toBe(false);            // unknown does not stop; the empty URL field does (the form)
  });

  it("does not touch nodes built without interface data", () => {
    expect(resolveAddresses([A, B]).map((n) => n.address)).toEqual(["198.18.30.2", "198.18.30.3"]);
  });
});

describe("stored peers: what changes and what is right already (1.45 rc2, F-E)", () => {
  const held = (name: string, role: string, host: string) => ({ uuid: `u-${name}`, name, role, url_host: host, url_port: 8001 });
  it("lists a peer that differs as changed and one that is exactly right as kept (no row for it)", () => {
    const stored = [held("fw-a", "standby", "192.0.2.9"), held("fw-b", "standby", "198.18.30.3")];
    expect(reusedPeers(stored, peers)).toEqual(["fw-a"]);
    expect(keptPeers(stored, peers)).toEqual(["fw-b"]);
    expect(setupItems(peers, false, stored).map((i) => `${i.kind}:${i.action}`)).toEqual(["kea_peer:set", "kea_settings:set"]);
  });
});
