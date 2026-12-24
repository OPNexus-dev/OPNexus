import { describe, expect, it } from "vitest";
import type { IpsecTunnel, OpenVpnInstance, OverlayPeer, WireguardTunnel } from "@/lib/api";
import {
  AUTO_COLLAPSE_NODES, BAR_MIN_NODES, LABELS_ALWAYS_MAX, NO_GROUP, buildGraph, defaultCollapsed, groupId, layoutGraph, spreadLabels, tableRows,
  type Layout, type VpnSources,
} from "@/lib/vpnOverview";

const counts = { targets: 1, active_targets: 1, changes: 0, errors: 0, retained: 0 };
const ipsec = (id: string, hosts: string[], remote: string, extra: Partial<IpsecTunnel> = {}): IpsecTunnel => ({
  id, description: `ipsec ${id}`, local_address: "192.0.2.1", remote_address: remote, ike_version: "ikev2", proposal: "default", local_identity: "a", remote_identity: "b",
  local_networks: "192.0.2.0/24", remote_networks: "198.51.100.0/24", esp_proposal: "default", enabled: true, target_host_ids: hosts, target_group_ids: [], pre_shared_key_set: true,
  created_at: "", updated_at: "", effective_host_ids: hosts, workflow_state: "synced", workflow_counts: counts, deployments: [], ...extra,
});
const openvpn = (id: string, hosts: string[], role: "server" | "client", extra: Partial<OpenVpnInstance> = {}): OpenVpnInstance => ({
  id, description: `ovpn ${id}`, role, proto: "udp", port: "1194", local: "", remote: role === "client" ? "203.0.113.9" : "", server_network: role === "server" ? "10.8.0.0/24" : "",
  cert_refs: {}, ca_refs: {}, tls_key_enabled: false, tls_key_mode: "crypt", enabled: true, target_host_ids: hosts, target_group_ids: [], tls_key_material_set: false,
  created_at: "", updated_at: "", effective_host_ids: hosts, workflow_state: "synced", workflow_counts: counts, deployments: [], ...extra,
});
const wireguard = (id: string, hosts: string[], extra: Partial<WireguardTunnel> = {}): WireguardTunnel => ({
  id, server_name: `wg ${id}`, server_public_key: "S", listen_port: "51820", server_tunnel_address: "10.9.0.1/24", dns: "", mtu: "", peer_name: `peer ${id}`, peer_public_key: `K${id}=`,
  peer_psk_enabled: false, peer_allowed_ips: "10.9.0.2/32", peer_endpoint_address: "203.0.113.20", peer_endpoint_port: "51820", peer_keepalive: "25", enabled: true,
  target_host_ids: hosts, target_group_ids: [], server_private_key_set: true, peer_psk_set: false, created_at: "", updated_at: "", effective_host_ids: hosts,
  workflow_state: "synced", workflow_counts: counts, deployments: [], ...extra,
});
const peer = (id: string, hostId: string | null, hostName: string | null = null): OverlayPeer => ({
  id, name: `site ${id}`, ip: "10.99.0.5", public_key: "k", host_id: hostId, host_name: hostName, connected: false, last_handshake_at: null, rx_bytes: 0, tx_bytes: 0, remote_endpoint: null,
});
const base = (over: Partial<VpnSources> = {}): VpnSources => ({ ipsec: [], openvpn: [], wireguard: [], hosts: [], groups: [], overlay: null, ...over });
const hosts = (n: number) => Array.from({ length: n }, (_, i) => ({ id: `h${String(i).padStart(3, "0")}`, name: `fw-${String(i).padStart(3, "0")}` }));

function overlaps(l: Layout): string[] {
  const boxes = [...l.nodes.map((n) => ({ ...n })), ...l.bars.map((b) => ({ ...b }))];
  const bad: string[] = [];
  for (let i = 0; i < boxes.length; i++) for (let j = i + 1; j < boxes.length; j++) {
    const a = boxes[i]; const b = boxes[j];
    if (a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h) bad.push(`${a.id} x ${b.id}`);
  }
  for (const b of boxes) if (b.x < 0 || b.y < 0 || b.x + b.w > l.width || b.y + b.h > l.height) bad.push(`${b.id} outside`);
  return bad;
}

describe("buildGraph", () => {
  it("one IPsec tunnel on two firewalls is two lines to one counterpart; the line links to the tunnel page", () => {
    const g = buildGraph(base({ hosts: hosts(2), ipsec: [ipsec("t1", ["h000", "h001"], "198.51.100.7")] }));
    expect(g.nodes.filter((n) => n.role === "firewall").map((n) => n.label)).toEqual(["fw-000", "fw-001"]);
    expect(g.nodes.filter((n) => n.role === "remote")).toHaveLength(1);
    expect(g.edges.map((e) => [e.kind, e.name, e.href])).toEqual([["ipsec", "ipsec t1", "/ipsec?tunnel=t1"], ["ipsec", "ipsec t1", "/ipsec?tunnel=t1"]]);
    expect(g.nodes.find((n) => n.id === "fw:h000")?.href).toBe("/hosts/h000");
  });

  it("OpenVPN: a server ends at the client network, a client at its remote; WireGuard at the peer; links use the filter parameter of each page", () => {
    const g = buildGraph(base({ hosts: hosts(1), openvpn: [openvpn("o1", ["h000"], "server"), openvpn("o2", ["h000"], "client")], wireguard: [wireguard("w1", ["h000"])] }));
    const remotes = g.nodes.filter((n) => n.role === "remote");
    expect(remotes.find((n) => n.clients)?.label).toBe("10.8.0.0/24");
    expect(remotes.map((n) => n.label)).toContain("203.0.113.9");
    expect(remotes.map((n) => n.label)).toContain("peer w1");
    expect(g.edges.map((e) => e.href).sort()).toEqual(["/openvpn?instance=o1", "/openvpn?instance=o2", "/wireguard?tunnel=w1"]);
  });

  it("the management tunnel is a star: one hub, a line per peer, a peer with a firewall link ends at that firewall", () => {
    const g = buildGraph(base({ hosts: hosts(2), overlay: { settings: { enabled: true }, peers: [peer("a", "h000"), peer("b", null)] } }));
    expect(g.nodes.filter((n) => n.role === "hub")).toHaveLength(1);
    const lines = g.edges.filter((e) => e.kind === "overlay");
    expect(lines.map((e) => e.from)).toEqual(["hub", "hub"]);
    expect(lines[0].to).toBe("fw:h000");
    expect(g.nodes.find((n) => n.id === lines[1].to)?.role).toBe("device");
    expect(buildGraph(base({ overlay: { settings: { enabled: true }, peers: [] } })).nodes).toHaveLength(0);   // nothing to star: no lonely hub
  });

  it("without the host list the names come from the deployment results, else the first characters of the id", () => {
    const t = ipsec("t1", ["aaaaaaaa-1111", "bbbbbbbb-2222"], "198.51.100.7", { deployments: [{ host_id: "aaaaaaaa-1111", host_name: "from-deploy", status: "success", message: null }] });
    const g = buildGraph(base({ hosts: null, groups: null, ipsec: [t] }));
    expect(g.nodes.filter((n) => n.role === "firewall").map((n) => n.label).sort()).toEqual(["bbbbbbbb", "from-deploy"]);
  });

  it("a tunnel without a firewall has no firewall node and no line but is in the table", () => {
    const g = buildGraph(base({ ipsec: [ipsec("t1", [], "198.51.100.7")] }));
    expect(g.edges).toHaveLength(1);
    expect(g.edges[0].from).toBeNull();
    expect(g.nodes.filter((n) => n.role !== "remote")).toHaveLength(0);   // the counterpart node exists but has no line, so it is not drawn
    expect(layoutGraph(g).empty).toBe(true);
    expect(tableRows(g)[0]).toMatchObject({ name: "ipsec t1", firewall: null });
  });

  it("firewalls take the first device group by name; only groups with firewalls in the picture are listed", () => {
    const g = buildGraph(base({
      hosts: hosts(3),
      groups: [{ id: "g2", name: "Zeta", host_ids: ["h000", "h001"] }, { id: "g1", name: "Alpha", host_ids: ["h001"] }, { id: "g3", name: "Empty", host_ids: [] }],
      ipsec: [ipsec("t1", ["h000", "h001", "h002"], "198.51.100.7")],
    }));
    expect(g.groups).toEqual([{ key: "g1", label: "Alpha" }, { key: "g2", label: "Zeta" }]);
    expect(Object.fromEntries(g.nodes.filter((n) => n.role === "firewall").map((n) => [n.label, n.group]))).toEqual({ "fw-000": "g2", "fw-001": "g1", "fw-002": null });
  });
});

describe("tableRows", () => {
  it("has every tunnel with the same data as the lines, sorted by kind then name; a management-tunnel line shows the peer as the firewall and OPNexus as the counterpart", () => {
    const g = buildGraph(base({
      hosts: hosts(2), ipsec: [ipsec("b", ["h000"], "198.51.100.7"), ipsec("a", ["h001"], "198.51.100.8", { enabled: false })], wireguard: [wireguard("w", ["h000"])],
      overlay: { settings: { enabled: true }, peers: [peer("p", "h001")] },
    }));
    const rows = tableRows(g);
    expect(rows.map((r) => [r.kind, r.name])).toEqual([["ipsec", "ipsec a"], ["ipsec", "ipsec b"], ["wireguard", "wg w"], ["overlay", "site p"]]);
    expect(rows[0]).toMatchObject({ enabled: false, firewall: { label: "fw-001", href: "/hosts/h001" }, counterpart: { label: "198.51.100.8" } });
    expect(rows[3]).toMatchObject({ firewall: { label: "fw-001" }, counterpart: { label: "OPNexus", hub: true } });
    expect(rows).toHaveLength(g.edges.length);
  });
});

describe("spreadLabels", () => {
  it("keeps labels at least the gap apart and in order, moves as little as it must", () => {
    expect(spreadLabels([10, 12, 40], 14)).toEqual([10, 24, 40]);
    expect(spreadLabels([30, 10, 10], 14)).toEqual([38, 10, 24]);
    expect(spreadLabels([5])).toEqual([5]);
    expect(spreadLabels([])).toEqual([]);
  });
});

describe("layoutGraph, small picture", () => {
  const g = buildGraph(base({ hosts: hosts(3), ipsec: [ipsec("t1", ["h000"], "198.51.100.7"), ipsec("t2", ["h001"], "198.51.100.7")], wireguard: [wireguard("w1", ["h001"])] }));

  it("puts firewalls left and counterparts right, one line per tunnel, names stay on the lines, nothing overlaps", () => {
    const l = layoutGraph(g);
    expect(l.nodes.filter((n) => n.col === 1)).toHaveLength(2);
    expect(l.nodes.filter((n) => n.col === 2)).toHaveLength(2);
    expect(l.edges).toHaveLength(3);
    expect(l.bars).toHaveLength(2);   // two counterpart kinds: the column has group bars, nothing is folded
    expect(l.bars.every((b) => !b.collapsed)).toBe(true);
    expect(l.labelsAlways).toBe(true);
    expect(l.captions.map((c) => c.col)).toEqual([1, 2]);
    expect(overlaps(l)).toEqual([]);
    for (const e of l.edges) {
      expect(e.x1).toBeLessThan(e.x2);
      expect(e.d).toMatch(/^M[\d.]+ [\d.]+ C/);
    }
  });

  it("the lines end at the right edge of the firewall box and the left edge of the counterpart box", () => {
    const l = layoutGraph(g);
    const fw = l.nodes.find((n) => n.id === "fw:h000")!;
    const line = l.edges.find((e) => e.edge?.id === "ipsec:t1:h000")!;
    expect(line.x1).toBe(fw.x + fw.w);
    expect(line.y1).toBeCloseTo(fw.y + fw.h / 2, 5);
    const to = l.nodes.find((n) => n.id === g.edges.find((e) => e.id === "ipsec:t1:h000")!.to)!;
    expect(line.x2).toBe(to.x);
  });

  it("two tunnels between the same two boxes run side by side, not on top of each other", () => {
    const two = buildGraph(base({ hosts: hosts(1), ipsec: [ipsec("t1", ["h000"], "198.51.100.7"), ipsec("t2", ["h000"], "198.51.100.7")] }));
    const l = layoutGraph(two);
    expect(l.edges).toHaveLength(2);
    expect(Math.abs(l.edges[0].y1 - l.edges[1].y1)).toBeGreaterThanOrEqual(5);
  });

  it("the management tunnel adds a hub column on the left, centred, with a line to each peer", () => {
    const star = buildGraph(base({ hosts: hosts(4), overlay: { settings: { enabled: true }, peers: [peer("a", "h000"), peer("b", "h001"), peer("c", "h002"), peer("d", null)] } }));
    const l = layoutGraph(star);
    const hub = l.nodes.find((n) => n.node.role === "hub")!;
    expect(hub.col).toBe(0);
    expect(hub.x).toBeLessThan(Math.min(...l.nodes.filter((n) => n.col === 1).map((n) => n.x)));
    expect(l.edges).toHaveLength(4);
    expect(l.edges.every((e) => e.x1 === hub.x + hub.w)).toBe(true);
    expect(l.captions.map((c) => c.col)).toEqual([0, 1]);
    expect(overlaps(l)).toEqual([]);
  });

  it("is deterministic: the same data in another order gives the same picture", () => {
    const a = buildGraph(base({ hosts: hosts(3), ipsec: [ipsec("t1", ["h000"], "198.51.100.7"), ipsec("t2", ["h002"], "198.51.100.9")] }));
    const b = buildGraph(base({ hosts: hosts(3).reverse(), ipsec: [ipsec("t2", ["h002"], "198.51.100.9"), ipsec("t1", ["h000"], "198.51.100.7")] }));
    const pos = (l: Layout) => l.nodes.map((n) => [n.id, n.x, n.y]).sort();
    expect(pos(layoutGraph(a))).toEqual(pos(layoutGraph(b)));
  });

  it("counterparts follow the firewalls they connect to, so lines do not cross needlessly", () => {
    const x = buildGraph(base({ hosts: hosts(3), ipsec: [ipsec("t1", ["h000"], "198.51.100.90"), ipsec("t2", ["h001"], "198.51.100.10"), ipsec("t3", ["h002"], "198.51.100.50")] }));
    const l = layoutGraph(x);
    const ys = [...l.edges].sort((p, q) => p.y1 - q.y1).map((e) => e.y2);
    expect(ys).toEqual([...ys].sort((p, q) => p - q));
  });
});

/** 60 firewalls in 6 device groups, each with an IPsec tunnel to its own site, a third also with WireGuard, plus the management tunnel for every fifth. */
function bigFleet(n = 60) {
  const hs = hosts(n);
  const groups = Array.from({ length: 6 }, (_, i) => ({ id: `g${i}`, name: `Region ${i}`, host_ids: hs.filter((_, k) => k % 6 === i && k % 11 !== 0).map((h) => h.id) }));
  return buildGraph(base({
    hosts: hs, groups,
    ipsec: hs.map((h, i) => ipsec(`i${i}`, [h.id], `198.51.100.${(i % 250) + 1}`)),
    wireguard: hs.filter((_, i) => i % 3 === 0).map((h, i) => wireguard(`w${i}`, [h.id])),
    overlay: { settings: { enabled: true }, peers: hs.filter((_, i) => i % 5 === 0).map((h, i) => peer(`p${i}`, h.id)) },
  }));
}

describe("layoutGraph, large fleet (60 firewalls)", () => {
  const g = bigFleet();

  it("starts folded: one bar per group, lines summed, a short picture", () => {
    const folded = defaultCollapsed(g);
    expect(folded.size).toBeGreaterThan(0);
    const l = layoutGraph(g, folded);
    expect(l.bars.length).toBeGreaterThan(0);
    expect(l.bars.every((b) => b.collapsed)).toBe(true);
    expect(l.nodes.filter((n) => n.col === 1)).toHaveLength(0);
    expect(l.edges.every((e) => e.aggregated || e.edge?.kind === "overlay")).toBe(true);
    expect(l.edges.filter((e) => e.aggregated).reduce((s, e) => s + e.count, 0) + l.edges.filter((e) => !e.aggregated).length).toBe(g.edges.filter((e) => e.from && e.to).length);
    expect(l.height).toBeLessThan(900);
    expect(l.labelsAlways).toBe(false);
    expect(overlaps(l)).toEqual([]);
  });

  it("unfolded: every box has its own row, nothing overlaps, everything is inside the picture, names go to hover and focus", () => {
    const l = layoutGraph(g, new Set());
    expect(l.nodes.filter((n) => n.col === 1)).toHaveLength(60);
    expect(l.nodes.filter((n) => n.col === 2).length).toBeGreaterThan(50);
    expect(l.nodes.length).toBeGreaterThan(110);
    expect(overlaps(l)).toEqual([]);
    expect(l.labelsAlways).toBe(false);
    expect(l.edges.length).toBeGreaterThan(60);
    for (const e of l.edges) { expect(e.label.y).toBeLessThanOrEqual(l.height); expect(e.d).not.toContain("NaN"); }
  });

  it("unfolding one group shows its boxes only", () => {
    const folded = defaultCollapsed(g);
    const open = new Set(folded); open.delete(groupId(1, "g0"));
    const l = layoutGraph(g, open);
    const inG0 = g.nodes.filter((n) => n.role === "firewall" && n.group === "g0").length;
    expect(l.nodes.filter((n) => n.col === 1)).toHaveLength(inG0);
    expect(l.bars.find((b) => b.id === groupId(1, "g0"))?.collapsed).toBe(false);
    expect(l.bars.find((b) => b.id === groupId(1, "g1"))?.collapsed).toBe(true);
    expect(overlaps(l)).toEqual([]);
  });

  it("a single flat list of 60 firewalls without any device group can still be folded (one bar)", () => {
    const flat = buildGraph(base({ hosts: hosts(60), ipsec: hosts(60).map((h, i) => ipsec(`i${i}`, [h.id], "198.51.100.1")) }));
    const folded = defaultCollapsed(flat);
    expect(folded.has(groupId(1, NO_GROUP))).toBe(true);
    const l = layoutGraph(flat, folded);
    expect(l.bars.find((b) => b.col === 1)).toMatchObject({ collapsed: true, count: 60, lines: 60 });
    expect(l.edges).toHaveLength(1);
    expect(l.edges[0]).toMatchObject({ aggregated: true, count: 60 });
  });

  it("small pictures never start folded; the thresholds are what the page promises", () => {
    expect(defaultCollapsed(buildGraph(base({ hosts: hosts(5), ipsec: [ipsec("t1", ["h000"], "198.51.100.1")] }))).size).toBe(0);
    expect(AUTO_COLLAPSE_NODES).toBeGreaterThan(BAR_MIN_NODES);
    expect(LABELS_ALWAYS_MAX).toBeGreaterThan(5);
  });
});
