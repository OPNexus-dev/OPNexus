// VPN overview (1.47 A-9, stage 1): the centrally managed tunnels as a graph, and the layout of that graph.
//
// Everything here is pure (no DOM, no fetch): `buildGraph` turns what OPNexus already knows (the IPsec, OpenVPN and WireGuard lists, the hosts,
// the device groups and the management-tunnel peers) into nodes and edges; `layoutGraph` gives every node a position in a fixed grid of
// columns, so nothing can overlap by construction, however many firewalls there are. There is no live state in stage 1.
//
//   column 0   the OPNexus hub (only when the management tunnel has peers): the star of the management tunnel
//   column 1   the firewalls (and management-tunnel devices that are not linked to a firewall yet)
//   column 2   the counterparts: remote gateways, WireGuard peers, the client network of an OpenVPN server
//
// Large fleets: the nodes of a column are grouped (device groups on the left, tunnel kinds on the right); a group can be folded into one bar
// that stands for all its nodes, and the lines to it are summed up. `defaultCollapsed` folds the groups when the picture would be too long.

import type { DeviceGroup, Host, IpsecTunnel, OpenVpnInstance, OverlayPeer, OverlaySettings, WireguardTunnel } from "@/lib/api";

export type VpnKind = "ipsec" | "openvpn" | "wireguard" | "overlay";
export const VPN_KINDS: readonly VpnKind[] = ["ipsec", "openvpn", "wireguard", "overlay"];

/** hub = the OPNexus management-tunnel hub; firewall = a managed firewall; device = a management-tunnel peer without a firewall link; remote = a counterpart. */
export type NodeRole = "hub" | "firewall" | "device" | "remote";

/** Group key of firewalls that belong to no device group. */
export const NO_GROUP = "__none";

export interface VpnNode {
  id: string;
  role: NodeRole;
  label: string;
  /** Second line (address, port); not translated. */
  detail?: string;
  /** Device group id (firewalls), `kind:<kind>` (counterparts), or null. */
  group: string | null;
  /** The existing page of the thing (a firewall); null for counterparts and the hub's own text. */
  href: string | null;
  /** The counterpart is the client network of an OpenVPN server (the page writes the word, the label is the network). */
  clients?: boolean;
}

export interface VpnEdge {
  id: string;
  kind: VpnKind;
  name: string;
  /** Networks, endpoint, tunnel address: free text for the table and the tooltip. */
  detail: string;
  /** Node id, or null when the tunnel is not assigned to any firewall (then it is only in the table). */
  from: string | null;
  to: string | null;
  /** The existing page that edits it. */
  href: string;
  enabled: boolean;
}

export interface VpnGraph {
  nodes: VpnNode[];
  edges: VpnEdge[];
  /** Device groups that hold at least one firewall of the picture, by name. */
  groups: { key: string; label: string }[];
}

export interface VpnSources {
  ipsec: readonly IpsecTunnel[];
  openvpn: readonly OpenVpnInstance[];
  wireguard: readonly WireguardTunnel[];
  /** Null: the account may not read the host list; the names then come from the deployment results, else the id. */
  hosts: readonly Pick<Host, "id" | "name">[] | null;
  /** Null: the account may not read the groups; every firewall is then in one list. */
  groups: readonly Pick<DeviceGroup, "id" | "name" | "host_ids">[] | null;
  /** Null: the account may not read the management tunnel. */
  overlay: { settings: Pick<OverlaySettings, "enabled">; peers: readonly OverlayPeer[] } | null;
}

const cmp = (a: string, b: string) => a.localeCompare(b, "en", { numeric: true, sensitivity: "base" });

export const HUB_ID = "hub";
const fwId = (hostId: string) => `fw:${hostId}`;

export function buildGraph(src: VpnSources): VpnGraph {
  const nodes = new Map<string, VpnNode>();
  const edges: VpnEdge[] = [];
  const hostName = new Map<string, string>((src.hosts ?? []).map((h) => [h.id, h.name]));
  for (const t of [...src.ipsec, ...src.openvpn, ...src.wireguard]) for (const d of t.deployments) if (!hostName.has(d.host_id)) hostName.set(d.host_id, d.host_name);

  // First group (by name) of each firewall.
  const sortedGroups = [...(src.groups ?? [])].sort((a, b) => cmp(a.name, b.name));
  const groupOf = new Map<string, string>();
  for (const g of sortedGroups) for (const id of g.host_ids) if (!groupOf.has(id)) groupOf.set(id, g.id);

  function firewall(hostId: string, fallbackName?: string | null): string {
    const id = fwId(hostId);
    if (!nodes.has(id)) nodes.set(id, { id, role: "firewall", label: hostName.get(hostId) ?? fallbackName ?? hostId.slice(0, 8), group: groupOf.get(hostId) ?? null, href: `/hosts/${hostId}` });
    return id;
  }
  function remote(kind: VpnKind, key: string, label: string, detail?: string, clients?: boolean): string {
    const id = `remote:${kind}:${key}`;
    if (!nodes.has(id)) nodes.set(id, { id, role: "remote", label, detail, group: `kind:${kind}`, href: null, clients });
    return id;
  }
  function add(edge: Omit<VpnEdge, "id" | "from" | "to">, hostIds: readonly string[], to: string, idBase: string) {
    if (hostIds.length === 0) { edges.push({ ...edge, id: idBase, from: null, to: null }); return; }
    for (const hostId of hostIds) edges.push({ ...edge, id: `${idBase}:${hostId}`, from: firewall(hostId), to });
  }

  for (const t of src.ipsec) {
    const to = remote("ipsec", t.remote_address, t.remote_address);
    const detail = [t.local_networks && t.remote_networks ? `${t.local_networks} ⇄ ${t.remote_networks}` : "", t.ike_version.toUpperCase()].filter(Boolean).join(" · ");
    add({ kind: "ipsec", name: t.description, detail, href: `/ipsec?tunnel=${t.id}`, enabled: t.enabled }, t.effective_host_ids, to, `ipsec:${t.id}`);
  }
  for (const o of src.openvpn) {
    const server = o.role === "server";
    const to = server ? remote("openvpn", `server:${o.id}`, o.server_network || o.description, o.server_network ? `${o.proto.toUpperCase()}/${o.port}` : undefined, true)
      : remote("openvpn", o.remote || o.id, o.remote || o.description);
    const detail = [server ? `${o.proto.toUpperCase()}/${o.port}` : o.remote, server ? o.server_network : ""].filter(Boolean).join(" · ");
    add({ kind: "openvpn", name: o.description, detail, href: `/openvpn?instance=${o.id}`, enabled: o.enabled }, o.effective_host_ids, to, `openvpn:${o.id}`);
  }
  for (const w of src.wireguard) {
    const peer = w.peer_name || w.peer_endpoint_address || w.peer_public_key.slice(0, 8) || w.id.slice(0, 8);
    const endpoint = w.peer_endpoint_address ? `${w.peer_endpoint_address}${w.peer_endpoint_port ? `:${w.peer_endpoint_port}` : ""}` : "";
    const to = remote("wireguard", w.peer_public_key || w.id, peer, endpoint || undefined);
    const detail = [endpoint, w.peer_allowed_ips].filter(Boolean).join(" · ");
    add({ kind: "wireguard", name: w.server_name, detail, href: `/wireguard?tunnel=${w.id}`, enabled: w.enabled }, w.effective_host_ids, to, `wireguard:${w.id}`);
  }
  if (src.overlay && src.overlay.peers.length > 0) {
    nodes.set(HUB_ID, { id: HUB_ID, role: "hub", label: "OPNexus", group: null, href: "/overlay" });
    for (const p of src.overlay.peers) {
      let to: string;
      if (p.host_id) to = firewall(p.host_id, p.host_name);
      else {
        to = `device:${p.id}`;
        nodes.set(to, { id: to, role: "device", label: p.name, detail: p.ip, group: null, href: "/overlay" });
      }
      edges.push({ id: `overlay:${p.id}`, kind: "overlay", name: p.name, detail: p.ip, from: HUB_ID, to, href: "/overlay", enabled: src.overlay.settings.enabled });
    }
  }

  const used = new Set<string>();
  for (const n of nodes.values()) if (n.role === "firewall" && n.group) used.add(n.group);
  const groups = sortedGroups.filter((g) => used.has(g.id)).map((g) => ({ key: g.id, label: g.name }));
  return { nodes: [...nodes.values()], edges, groups };
}

// ───────────────────────── layout ─────────────────────────

export const COL_W = 210;
export const COL_GAP = 150;
export const PAD = 12;
export const ROW = 34;
export const NODE_H = 26;
export const BAR_H = 26;
const GROUP_GAP = 10;
/** Room above the columns for their captions. */
export const CAPTION_H = 18;
const LABEL_GAP = 14;
/** More nodes in one column than this: the column gets group bars even with a single group. */
export const BAR_MIN_NODES = 12;
/** More nodes than this in the whole picture: the groups start folded. */
export const AUTO_COLLAPSE_NODES = 24;
/** Up to this many separate lines the names stay on the lines; beyond, they show when a line is pointed at or focused. */
export const LABELS_ALWAYS_MAX = 14;

export interface PlanGroup { key: string; col: 1 | 2; nodeIds: string[] }
export interface Plan {
  /** The hub (when the management tunnel has peers) and the other nodes with at least one line, grouped by column in drawing order. */
  hub: VpnNode | null;
  groups: PlanGroup[];
  /** A column gets group bars (so its groups can be folded) when it has two groups or more than BAR_MIN_NODES nodes. */
  bars: { 1: boolean; 2: boolean };
}

const columnOf = (n: VpnNode): 0 | 1 | 2 => (n.role === "hub" ? 0 : n.role === "remote" ? 2 : 1);

/** Which nodes are drawn, how they are grouped and in which order: groups by name, nodes by name, counterparts by where their lines come from. */
export function planGraph(graph: VpnGraph): Plan {
  const linked = new Set<string>();
  for (const e of graph.edges) { if (e.from) linked.add(e.from); if (e.to) linked.add(e.to); }
  const nodes = graph.nodes.filter((n) => linked.has(n.id));
  const hub = nodes.find((n) => n.role === "hub") ?? null;

  const groupOrder = new Map<string, number>(graph.groups.map((g, i) => [g.key, i]));
  const byFirewall = (a: VpnNode, b: VpnNode) =>
    (groupOrder.get(a.group ?? NO_GROUP) ?? 1e6) - (groupOrder.get(b.group ?? NO_GROUP) ?? 1e6) || (a.role === b.role ? 0 : a.role === "firewall" ? -1 : 1) || cmp(a.label, b.label) || cmp(a.id, b.id);
  const left = nodes.filter((n) => columnOf(n) === 1).sort(byFirewall);
  const leftIndex = new Map(left.map((n, i) => [n.id, i]));

  // Counterparts: the kind order, then the mean position of the firewalls they connect to (fewer crossings), then the name.
  const nodeById = new Map(graph.nodes.map((n) => [n.id, n]));
  const partners = new Map<string, number[]>();
  for (const e of graph.edges) {
    if (!e.from || !e.to) continue;
    for (const [far, near] of [[e.from, e.to], [e.to, e.from]] as const) {
      const i = leftIndex.get(near);
      if (nodeById.get(far)?.role === "remote" && i !== undefined) partners.set(far, [...(partners.get(far) ?? []), i]);
    }
  }
  const mean = (id: string) => { const p = partners.get(id) ?? []; return p.length ? p.reduce((s, x) => s + x, 0) / p.length : 1e6; };
  const kindRank = (n: VpnNode) => VPN_KINDS.indexOf(((n.group ?? "").replace("kind:", "") as VpnKind));
  const right = nodes.filter((n) => columnOf(n) === 2).sort((a, b) => kindRank(a) - kindRank(b) || mean(a.id) - mean(b.id) || cmp(a.label, b.label) || cmp(a.id, b.id));

  const groups: PlanGroup[] = [];
  const push = (col: 1 | 2, key: string, id: string) => {
    let g = groups.find((x) => x.col === col && x.key === key);
    if (!g) { g = { key, col, nodeIds: [] }; groups.push(g); }
    g.nodeIds.push(id);
  };
  for (const n of left) push(1, n.group ?? NO_GROUP, n.id);
  for (const n of right) push(2, n.group ?? "kind:ipsec", n.id);
  const bars = {
    1: groups.filter((g) => g.col === 1).length >= 2 || left.length > BAR_MIN_NODES,
    2: groups.filter((g) => g.col === 2).length >= 2 || right.length > BAR_MIN_NODES,
  };
  return { hub, groups, bars };
}

/** Group keys (`<col>:<key>`) that start folded: all of them when the picture holds more than AUTO_COLLAPSE_NODES nodes, otherwise none. */
export function defaultCollapsed(graph: VpnGraph): Set<string> {
  const plan = planGraph(graph);
  const count = plan.groups.reduce((s, g) => s + g.nodeIds.length, 0);
  if (count <= AUTO_COLLAPSE_NODES) return new Set();
  return new Set(plan.groups.filter((g) => plan.bars[g.col]).map((g) => groupId(g.col, g.key)));
}

export const groupId = (col: 1 | 2, key: string) => `${col}:${key}`;

export interface LNode { id: string; col: 0 | 1 | 2; x: number; y: number; w: number; h: number; node: VpnNode }
export interface LBar { id: string; col: 1 | 2; key: string; x: number; y: number; w: number; h: number; collapsed: boolean; count: number; /** Tunnels (lines) that end at the nodes of the group. */ lines: number }
export interface LEdge {
  id: string;
  /** A real tunnel (edge set) or the sum of several lines to or from a folded group. */
  aggregated: boolean;
  /** Tunnels this line stands for. */
  count: number;
  kinds: VpnKind[];
  /** The tunnel itself (not for sums). */
  edge: VpnEdge | null;
  d: string;
  x1: number; y1: number; x2: number; y2: number;
  /** Where the name sits (middle of the line, moved apart from the other names of the same column pair). */
  label: { x: number; y: number };
}
export interface Layout {
  width: number;
  height: number;
  nodes: LNode[];
  bars: LBar[];
  edges: LEdge[];
  /** One caption per column, drawn above it. */
  captions: { col: 0 | 1 | 2; x: number; y: number }[];
  /** Names stay on the lines (few lines) or show only when a line is pointed at or focused. */
  labelsAlways: boolean;
  /** The picture has no lines (nothing to draw). */
  empty: boolean;
}

/** Moves labels down just enough that neighbours keep `gap` between them; the order stays. Returns the new y of each input, in input order. */
export function spreadLabels(ys: readonly number[], gap: number = LABEL_GAP): number[] {
  const order = ys.map((y, i) => i).sort((a, b) => ys[a] - ys[b] || a - b);
  const out = new Array<number>(ys.length);
  let last = -Infinity;
  for (const i of order) { out[i] = Math.max(ys[i], last + gap); last = out[i]; }
  return out;
}

export function layoutGraph(graph: VpnGraph, collapsed: ReadonlySet<string> = new Set()): Layout {
  const plan = planGraph(graph);
  const byId = new Map(graph.nodes.map((n) => [n.id, n]));
  const drawable = graph.edges.filter((e) => e.from && e.to && byId.has(e.from) && byId.has(e.to));
  const cols: (0 | 1 | 2)[] = [];
  if (plan.hub) cols.push(0);
  if (plan.groups.some((g) => g.col === 1)) cols.push(1);
  if (plan.groups.some((g) => g.col === 2)) cols.push(2);
  const colX = new Map<number, number>(cols.map((c, i) => [c, PAD + i * (COL_W + COL_GAP)]));
  const width = PAD * 2 + cols.length * COL_W + Math.max(0, cols.length - 1) * COL_GAP;

  const nodes: LNode[] = [];
  const bars: LBar[] = [];
  const rep = new Map<string, string>(); // node id -> what stands for it (itself or its folded bar)
  const bottoms: number[] = [];

  for (const col of [1, 2] as const) {
    if (!colX.has(col)) continue;
    let y = PAD + CAPTION_H;
    for (const g of plan.groups.filter((x) => x.col === col)) {
      const id = groupId(col, g.key);
      const fold = plan.bars[col] && collapsed.has(id);
      if (plan.bars[col]) {
        bars.push({ id, col, key: g.key, x: colX.get(col)!, y, w: COL_W, h: BAR_H, collapsed: fold, count: g.nodeIds.length, lines: 0 });
        y += ROW;
      }
      for (const nodeId of g.nodeIds) {
        if (fold) { rep.set(nodeId, id); continue; }
        nodes.push({ id: nodeId, col, x: colX.get(col)!, y, w: COL_W, h: NODE_H, node: byId.get(nodeId)! });
        rep.set(nodeId, nodeId);
        y += ROW;
      }
      if (plan.bars[col]) y += GROUP_GAP;
    }
    bottoms.push(y);
  }
  const contentBottom = Math.max(PAD + CAPTION_H + NODE_H, ...bottoms);
  if (plan.hub) {
    const hubHeight = NODE_H + 8;
    nodes.push({ id: plan.hub.id, col: 0, x: colX.get(0)!, y: Math.max(PAD + CAPTION_H, (contentBottom + PAD + CAPTION_H - hubHeight) / 2), w: COL_W, h: hubHeight, node: plan.hub });
    rep.set(plan.hub.id, plan.hub.id);
  }
  const height = contentBottom + PAD;

  const box = new Map<string, { x: number; y: number; w: number; h: number; col: number }>();
  for (const n of nodes) box.set(n.id, { x: n.x, y: n.y, w: n.w, h: n.h, col: n.col });
  for (const b of bars) box.set(b.id, { x: b.x, y: b.y, w: b.w, h: b.h, col: b.col });

  // Lines: those between two visible nodes stay single; whatever touches a folded bar is summed per pair.
  type Pair = { a: string; b: string; items: VpnEdge[] };
  const pairs = new Map<string, Pair>();
  for (const e of drawable) {
    let a = rep.get(e.from!); let b = rep.get(e.to!);
    if (!a || !b) continue;
    if (box.get(a)!.col > box.get(b)!.col) [a, b] = [b, a];
    const key = `${a}|${b}`;
    if (!pairs.has(key)) pairs.set(key, { a, b, items: [] });
    pairs.get(key)!.items.push(e);
  }
  const edges: LEdge[] = [];
  const path = (x1: number, y1: number, x2: number, y2: number) => { const xm = (x1 + x2) / 2; return `M${x1} ${y1} C${xm} ${y1} ${xm} ${y2} ${x2} ${y2}`; };
  for (const p of pairs.values()) {
    const A = box.get(p.a)!; const B = box.get(p.b)!;
    const folded = bars.some((b) => b.collapsed && (b.id === p.a || b.id === p.b));
    const x1 = A.x + A.w; const x2 = B.x;
    const ay = A.y + A.h / 2; const by = B.y + B.h / 2;
    if (folded) {
      edges.push({ id: `sum:${p.a}|${p.b}`, aggregated: true, count: p.items.length, kinds: VPN_KINDS.filter((k) => p.items.some((i) => i.kind === k)), edge: null, d: path(x1, ay, x2, by), x1, y1: ay, x2, y2: by, label: { x: (x1 + x2) / 2, y: (ay + by) / 2 } });
      continue;
    }
    p.items.forEach((e, i) => {
      const off = (i - (p.items.length - 1) / 2) * 5;
      const y1 = ay + off; const y2 = by + off;
      edges.push({ id: e.id, aggregated: false, count: 1, kinds: [e.kind], edge: e, d: path(x1, y1, x2, y2), x1, y1, x2, y2, label: { x: (x1 + x2) / 2, y: (y1 + y2) / 2 } });
    });
  }
  for (const b of bars) {
    const members = new Set(plan.groups.find((g) => groupId(g.col, g.key) === b.id)?.nodeIds ?? []);
    b.lines = drawable.filter((e) => members.has(e.from!) || members.has(e.to!)).length;
  }

  // Names: spread the labels of each column pair so they do not sit on top of each other.
  const byColumns = new Map<string, LEdge[]>();
  for (const e of edges) {
    const k = `${Math.round(e.x1)}`;
    byColumns.set(k, [...(byColumns.get(k) ?? []), e]);
  }
  for (const list of byColumns.values()) {
    const ys = spreadLabels(list.map((e) => e.label.y));
    list.forEach((e, i) => { e.label = { x: e.label.x, y: ys[i] }; });
  }
  const real = edges.filter((e) => !e.aggregated).length;
  const captions = cols.map((col) => ({ col, x: colX.get(col)!, y: PAD + 10 }));
  return { width, height: Math.max(height, ...edges.map((e) => e.label.y + PAD)), nodes, bars, edges, captions, labelsAlways: real > 0 && real <= LABELS_ALWAYS_MAX && real === edges.length, empty: edges.length === 0 };
}

/** What the table shows: every tunnel, also those without a firewall. */
export interface VpnRow {
  id: string;
  kind: VpnKind;
  name: string;
  firewall: { label: string; href: string | null } | null;
  counterpart: { label: string; clients: boolean; hub: boolean } | null;
  detail: string;
  enabled: boolean;
  href: string;
}

export function tableRows(graph: VpnGraph): VpnRow[] {
  const byId = new Map(graph.nodes.map((n) => [n.id, n]));
  return graph.edges
    .map((e): VpnRow => {
      // A management-tunnel line runs hub -> firewall/device: the "firewall" cell is the peer, the "counterpart" the hub.
      const fromNode = e.from ? byId.get(e.from) : undefined;
      const toNode = e.to ? byId.get(e.to) : undefined;
      const fw = e.kind === "overlay" ? toNode : fromNode;
      const other = e.kind === "overlay" ? fromNode : toNode;
      return {
        id: e.id, kind: e.kind, name: e.name, detail: e.detail, enabled: e.enabled, href: e.href,
        firewall: fw ? { label: fw.label, href: fw.role === "firewall" ? fw.href : null } : null,
        counterpart: other ? { label: other.label, clients: !!other.clients, hub: other.role === "hub" } : null,
      };
    })
    .sort((a, b) => VPN_KINDS.indexOf(a.kind) - VPN_KINDS.indexOf(b.kind) || cmp(a.name, b.name) || cmp(a.id, b.id));
}
