// 1.45 K2: the assistant "Set up HA" of the Kea HA card. Pure helpers: the prerequisite check of both nodes, the proposal of the two peers and the rows of
// the batch. Nothing here talks to a firewall; the component reads, the server judges (kea_ha_guard) and stays the authority.
import type { BatchItem } from "@/lib/networkBatch";
import type { HaSyncPreview } from "@/lib/haSync";
import type { KeaHa, KeaStoredPeer } from "@/lib/dhcp";

/** The port the proposal gives a peer: Kea's own HA listener must not use the port of the Kea Control Agent (8000 by default). */
export const DEFAULT_PEER_PORT = 8001;

/** What the assistant has read of one node; `null` = could not be read (never "fine"). */
export interface SetupNode {
  hostId: string;
  /** The name OPNexus knows the firewall by (not necessarily its host name). */
  hostName: string;
  /** The real host name of the firewall, as Kea uses it while the server name is empty (read from `%this_server_name`); `null` = not readable or an own server name hides it. */
  keaName: string | null;
  version: string | null;
  /** The interface names of the firewall (lan, wan, opt1 ...). */
  interfaces: string[] | null;
  /** The address the proposal uses for this node: an own (non-CARP) address on the interface Kea serves. "" = could not be determined: nothing is proposed, never the management address. */
  address: string;
  /** The interfaces Kea serves on this node (empty when Kea is not configured there yet); `null` = not readable. With `addrs` the assistant picks `address` (see `resolveAddresses`). */
  served?: string[] | null;
  /** interface name -> the first own (non-CARP) address of the interface, without the prefix length. */
  addrs?: Record<string, string>;
  keaInstalled: boolean | null;
  /** DHCP of dnsmasq is on (Kea does not start on the same interface then). */
  dnsmasqDhcp: boolean | null;
  ha: KeaHa | null;
}

export type SetupState = "ok" | "fail" | "unknown";
export interface SetupCheck {
  id: "firmware" | "interfaces" | "kea" | "sync" | "names" | "addresses" | "port" | "dnsmasq" | "existing";
  state: SetupState;
  params: Record<string, string>;
}

export interface SetupPeer { name: string; role: "primary" | "standby"; url: string }

/** `http://192.0.2.1:8001/` -> 8001; null when the URL has no port. */
export function urlPort(url: string): number | null {
  const m = /^https?:\/\/(?:\[[^\]]*\]|[^/:?#]+)(?::(\d+))?/i.exec(url.trim());
  return m && m[1] ? Number(m[1]) : null;
}

/** The URL check of the form: http(s), a host, a port (Kea's HA needs one), no user info, no blank. */
export function peerUrlValid(url: string): boolean {
  return /^https?:\/\/(?:\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]+):\d{1,5}\/?$/.test(url.trim()) && Number(urlPort(url)) > 0 && Number(urlPort(url)) <= 65535;
}

/** The name a node has in the pair: its real host name (what the guard of the server judges, 1.45 rc1 finding); only when that cannot be read the name OPNexus knows it by. */
export const peerName = (n: SetupNode) => n.keaName || n.hostName;

/**
 * The address of each node for the proposal (1.45 rc2, F-C): an own address on the interface Kea serves. Kea serves the same interfaces on both nodes (the
 * configuration is copied), so a node on which Kea is not configured yet (the partner of a pair that is being set up) takes the interfaces of the other node.
 * An address that cannot be found stays "": never the address OPNexus talks to (on a firewall with a VLAN or CARP network that is the management address, and
 * a peer on it would be wrong), never a guess.
 */
export function resolveAddresses(nodes: [SetupNode, SetupNode]): [SetupNode, SetupNode] {
  const pick = (n: SetupNode, other: SetupNode): SetupNode => {
    if (!n.addrs) return n;
    const order = [...(n.served ?? []), ...(other.served ?? [])];
    const found = order.find((i) => n.addrs![i]);
    return { ...n, address: found ? n.addrs[found] : "" };
  };
  return [pick(nodes[0], nodes[1]), pick(nodes[1], nodes[0])];
}

/** The two peers from the real host names of the nodes: the node the assistant runs on is the primary, the partner the standby (OPNexus' own choice, editable on the firewall later). A node without a determined address gets an empty URL (the person fills it in). */
export function proposePeers(nodes: [SetupNode, SetupNode], port: number = DEFAULT_PEER_PORT): [SetupPeer, SetupPeer] {
  const url = (n: SetupNode) => (n.address ? `http://${n.address.includes(":") && !n.address.startsWith("[") ? `[${n.address}]` : n.address}:${port}/` : "");
  return [
    { name: peerName(nodes[0]), role: "primary", url: url(nodes[0]) },
    { name: peerName(nodes[1]), role: "standby", url: url(nodes[1]) },
  ];
}

const sameSet = (a: string[], b: string[]) => a.length === b.length && [...a].sort().join("\n") === [...b].sort().join("\n");

/** Whether the peers already on the nodes are exactly these two (same name and URL host:port) - then the assistant only has to switch HA on. */
export function peersMatch(ha: KeaHa | null, peers: SetupPeer[]): boolean {
  if (!ha || ha.peers.length !== peers.length) return false;
  const key = (name: string, host: string, port: number | null) => `${name.toLowerCase()}|${host.toLowerCase()}|${port ?? ""}`;
  const have = ha.peers.map((p) => key(p.name, p.url_host, p.url_port));
  const want = peers.map((p) => {
    const m = /^https?:\/\/(\[[^\]]*\]|[^/:?#]+)/i.exec(p.url);
    return key(p.name, (m ? m[1] : "").replace(/^\[|\]$/g, ""), urlPort(p.url));
  });
  return sameSet(have, want);
}

/** The peers a node holds right now: with HA off the stored rows (with uuid), with HA on the peers; null = the stored rows could not be read. */
export function heldPeers(ha: KeaHa | null): KeaStoredPeer[] | null {
  if (!ha) return null;
  if (ha.stored_peers === null) return null;
  if (ha.stored_peers) return ha.stored_peers;
  return ha.peers.map((p) => ({ ...p, uuid: "" }));
}

const hostPort = (url: string) => {
  const m = /^https?:\/\/(\[[^\]]*\]|[^/:?#]+)/i.exec(url);
  return `${(m ? m[1] : "").replace(/^\[|\]$/g, "").toLowerCase()}:${urlPort(url) ?? ""}`;
};
const sameName = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
const identical = (held: KeaStoredPeer, want: SetupPeer) => held.role === want.role && `${held.url_host.toLowerCase()}:${held.url_port ?? ""}` === hostPort(want.url);

/** Peers on the node that the proposal does not name: they would be a second peer with another name (and maybe the same address), the server refuses that. */
export const extraPeers = (held: KeaStoredPeer[], peers: SetupPeer[]) => held.filter((h) => !peers.some((p) => sameName(p.name, h.name)));
/** Peers the proposal names that the node holds already: the batch changes these instead of adding a second one (those that differ; one that is exactly right gets no row, see `keptPeers`). */
export const reusedPeers = (held: KeaStoredPeer[], peers: SetupPeer[]) =>
  peers.filter((p) => held.some((h) => sameName(p.name, h.name) && !identical(h, p))).map((p) => p.name);
/** Peers the node holds already exactly like the proposal: no row at all. */
export const keptPeers = (held: KeaStoredPeer[], peers: SetupPeer[]) =>
  peers.filter((p) => held.some((h) => sameName(p.name, h.name) && identical(h, p))).map((p) => p.name);
const describe = (p: KeaStoredPeer) => `${p.name} (${p.role}, ${p.url_host}${p.url_port ? `:${p.url_port}` : ""})`;

/**
 * The prerequisites. `fail` stops the assistant before anything is written; `unknown` (could not be read) does not stop it, the preview of the batch
 * and the server's own guards judge what is left. `sync` is the read-only preview of the config sync of THIS node (null: could not be read).
 */
export function setupChecks(nodes: [SetupNode, SetupNode], peers: SetupPeer[], sync: HaSyncPreview | null): SetupCheck[] {
  const [a, b] = nodes;
  const out: SetupCheck[] = [];
  const add = (id: SetupCheck["id"], state: SetupState, params: Record<string, string> = {}) => out.push({ id, state, params });

  if (!a.version || !b.version) add("firmware", "unknown");
  else add("firmware", a.version === b.version ? "ok" : "fail", { a: a.version, b: b.version });

  if (!a.interfaces || !b.interfaces) add("interfaces", "unknown");
  else {
    const only = [...a.interfaces.filter((n) => !b.interfaces!.includes(n)), ...b.interfaces.filter((n) => !a.interfaces!.includes(n))];
    add("interfaces", only.length === 0 ? "ok" : "fail", { names: only.join(", ") });
  }

  if (a.keaInstalled === null || b.keaInstalled === null) add("kea", "unknown");
  else {
    const missing = nodes.filter((n) => !n.keaInstalled).map((n) => n.hostName);
    add("kea", missing.length === 0 ? "ok" : "fail", { hosts: missing.join(", ") });
  }

  if (sync === null) add("sync", "unknown");
  // `reason` picks the text: without a receiver there is no partner name to show (no empty brackets)
  else add("sync", sync.can_execute ? "ok" : "fail", { reason: sync.receivers.length > 0 ? "partners" : "none", partners: sync.receivers.join(", ") });

  // The peer names are the REAL host names of the nodes (the proposal; Kea uses the host name while `this_server_name` is empty, and the guard of the server judges
  // exactly that) and `this_server_name` stays empty: an explicit name together with the sync breaks the partner's Kea (the sync copies the name too).
  // A host name that cannot be read is "unknown", never "ok": the proposal then falls back to the name OPNexus uses and the server judges it again.
  const named = nodes.filter((n) => n.ha?.explicit_name).map((n) => n.hostName);
  const unread = nodes.filter((n) => !n.keaName).map((n) => n.hostName);
  const differs = nodes.filter((n) => n.keaName && n.keaName !== n.hostName).map((n) => `${n.hostName}: ${n.keaName}`);
  if (nodes.some((n) => n.ha === null)) add("names", "unknown");
  else if (named.length > 0) add("names", "fail", { reason: "explicit", hosts: named.join(", ") });
  else if (unread.length > 0) add("names", "unknown", { reason: "hostname", hosts: unread.join(", ") });
  else if (sameName(peerName(a), peerName(b))) add("names", "fail", { reason: "same", name: peerName(a) });
  else if (peers.some((p, i) => p.name !== peerName(nodes[i]))) add("names", "fail", { reason: "mismatch", names: nodes.map(peerName).join(", ") });
  else add("names", "ok", differs.length > 0 ? { differs: differs.join("; ") } : {});

  // The address of each peer is an own address of the node on the network Kea serves. Where that cannot be found nothing is proposed (the field stays empty) and
  // the check says so: the person enters the address, OPNexus never falls back to the address it talks to (the management address) on its own.
  const noAddress = nodes.filter((n) => !n.address).map((n) => n.hostName);
  add("addresses", noAddress.length === 0 ? "ok" : "unknown", noAddress.length === 0 ? {} : { reason: "address", hosts: noAddress.join(", ") });

  const ports = new Set(peers.map((p) => urlPort(p.url)).filter((p): p is number => p !== null));
  const agent = nodes.map((n) => n.ha?.ctrl_port).filter((p): p is number => typeof p === "number" && ports.has(p));
  if (nodes.some((n) => n.ha?.ctrl_port == null)) add("port", agent.length > 0 ? "fail" : "unknown", { port: String(agent[0] ?? "") });
  else add("port", agent.length === 0 ? "ok" : "fail", { port: String(agent[0] ?? "") });

  if (a.dnsmasqDhcp === null || b.dnsmasqDhcp === null) add("dnsmasq", "unknown");
  else {
    const on = nodes.filter((n) => n.dnsmasqDhcp).map((n) => n.hostName);
    add("dnsmasq", on.length === 0 ? "ok" : "fail", { hosts: on.join(", ") });
  }

  // HA is not on yet. Peers saved on THIS node (left over from an earlier setup, F-1 of live test K1) are shown: those with a name of the proposal are changed instead of
  // added a second time, any other must be deleted first (allowed while HA is off). The partner gets the configuration by the sync, which replaces its own.
  const held = heldPeers(a.ha);
  if (nodes.some((n) => n.ha === null)) add("existing", "unknown");
  else if (nodes.some((n) => n.ha?.enabled)) add("existing", "fail", { reason: "on" });
  else if (held === null) add("existing", "unknown");
  else if (extraPeers(held, peers).length > 0) add("existing", "fail", { reason: "peers", host: a.hostName, peers: held.map(describe).join(", ") });
  else add("existing", "ok", held.length > 0 ? { host: a.hostName, reuse: reusedPeers(held, peers).join(", "), kept: keptPeers(held, peers).join(", ") } : {});
  return out;
}

export const setupBlocked = (checks: SetupCheck[]) => checks.some((c) => c.state === "fail");

/**
 * The rows of the batch: the two peers (those the node does not hold yet) and, last, the switch that turns HA on. The batch engine wants the settings row
 * last; `defer_apply` is set by the assistant itself.
 */
export function setupItems(peers: SetupPeer[], present: boolean, held: KeaStoredPeer[] = []): BatchItem[] {
  // a peer of the same name that the node holds is changed (when it differs) instead of added a second time; a peer it holds exactly like this needs no row
  const rows = (p: SetupPeer): BatchItem[] => {
    const have = held.find((h) => sameName(h.name, p.name));
    const fields = { name: p.name, role: p.role, url: p.url };
    if (!have) return [{ kind: "kea_peer", action: "add", fields }];
    return identical(have, p) || !have.uuid ? [] : [{ kind: "kea_peer", action: "set", uuid: have.uuid, fields }];
  };
  const items: BatchItem[] = present ? [] : peers.flatMap(rows);
  items.push({ kind: "kea_settings", action: "set", fields: { "ha.enabled": "1" } });
  return items;
}
