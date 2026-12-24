// Presentation mode (1.46, A11): everything the interface shows that names a customer, a person or an address is replaced by a
// stand-in, so a screenshot or a shared screen is safe to show. One place does it: the answers of the API are masked in lib/api.ts
// before any page sees them, and writes are refused there as well (a form filled with stand-ins must never reach a firewall).
//
// What is replaced (the same real value always becomes the same stand-in within one browser session, and two different real
// values never share one, so the pictures stay consistent and relations stay visible):
//   IPv4         a.b.c.d       -> 192.0.2.d, 198.51.100.d, 203.0.113.d (documentation ranges, RFC 5737), then 198.18.0.0/15 and 100.64.0.0/10;
//                              the first three octets are mapped as one unit, so addresses of one /24 stay together
//   IPv6         2001:db8::/32 (RFC 3849), one /64 per real /64; link-local stays fe80::n
//   MAC          00:00:5e:00:53:xx (RFC 7042)
//   domain names host-NN.example.net (RFC 2606)
//   e-mail       user-NN@example.net
//   firewalls    fw-NN        (host objects, every host_name field, the lists of names under `hosts`/`host_names` and the audit's {id, name} hosts; the
//                              list of the instance's firewalls is read once per session before the first answer is shown, so names in free text are known too)
//   clusters     cluster-NN   (cluster_name fields and cluster objects)
//   devices      device-NN    (the `hostname` of a lease, a reservation or a host override: replaced in its own field only, never searched for in free text)
//   accounts     user-NN      (fields such as username, actor, created_by; firewall accounts also full_name, the name of a firewall user in the fleet, adopt and live answers)
//   groups       group-NN     (the name of a firewall group: central groups, live groups, adopt rows)
//   personal ids id-NN        (client_id, chat_id, room_id, duid ...: they hold a MAC address, a phone-bound chat or a room of a person)
//
// Help, not a guarantee: free text is only scanned for these patterns and for the names learned so far. Nothing here can find a customer
// name that sits in a description, a certificate subject or a rule comment. Look at the screen before you share it.

export const PRESENTATION_STORAGE_KEY = "opnexus-presentation";
export const PRESENTATION_MAP_KEY = "opnexus-presentation-map";
export const PRESENTATION_EVENT = "opnexus:presentation";
/** Set in the session once the firewall list of the instance has been read into the tables (see primeHostNames). */
export const PRESENTATION_PRIMED_KEY = "opnexus-presentation-primed";

/** POSTs that are not changes: signing in and out must keep working, whatever the mode. */
const ALWAYS_ALLOWED = /^\/auth\/(login|logout)(\/|\?|$)/;

/** POSTs that only READ (P12 N4): previews, the diagnostics, a re-read of the firewall. They change nothing on a firewall (a preview with a stand-in value is
 *  merely wrong, and the execute that follows is refused), so a demonstration can show them. Everything else that is not a GET stays refused. The list is
 *  explicit on purpose: a new write route is blocked until somebody decides it is harmless. Each entry matches a route of the route table. */
const READ_ONLY_POSTS: readonly RegExp[] = [
  /^\/hosts\/[^/?]+\/network\/(changes|batches)\/preview(\?|$)/,
  /^\/hosts\/[^/?]+\/ha-sync\/restart\/preview(\?|$)/,
  /^\/hosts\/[^/?]+\/dhcp\/leases\/delete\/preview(\?|$)/,
  /^\/hosts\/[^/?]+\/maintenance\/(preview|carp-preview|check-updates)(\?|$)/,
  /^\/hosts\/[^/?]+\/restore\/preview(\?|$)/,
  /^\/hosts\/[^/?]+\/rule-cleanup\/preview(\?|$)/,
  /^\/hosts\/[^/?]+\/diagnostics\/(dns|ping|portprobe|traceroute)(\?|$)/,
  /^\/hosts\/[^/?]+\/dns\/(refresh|blocklist-test)(\?|$)/,
  /^\/hosts\/[^/?]+\/compliance\/check(\?|$)/,
  /^\/compliance\/check(\?|$)/,
  /^\/dns\/resolve(\?|$)/,
  /^\/groups\/[^/?]+\/preview(\?|$)/,
  /^\/blueprint-runs\/[^/?]+\/preview(\?|$)/,
  /^\/rollouts\/plans\/[^/?]+\/preview(\?|$)/,
  /^\/config\/import\/plan(\?|$)/,
];

/** The alarms and the other reads of the 1.46 fleet pages are GETs; this is for the few POSTs that read. */
export function isReadOnlyPost(path: string): boolean {
  return READ_ONLY_POSTS.some((pattern) => pattern.test(path));
}

/** A request that may not be sent while the mode is on. Reads (GET, HEAD), the reading POSTs of the list above and signing in or out pass. */
export function isBlockedInPresentation(method: string | undefined, path: string): boolean {
  const verb = (method ?? "GET").toUpperCase();
  if (verb === "GET" || verb === "HEAD") return false;
  return !ALWAYS_ALLOWED.test(path) && !(verb === "POST" && isReadOnlyPost(path));
}

/** Does this permission change something (so that its controls are disabled while the mode is on)? Reads and the personal-data read stay. */
export function isWritePermission(permission: string): boolean {
  return !(permission.endsWith(".read") || permission === "hosts.leases");
}

// ── tables ────────────────────────────────────────────────────────────────

type Table = Record<string, string>;
interface MaskState {
  v4: Table;                 // "a.b.c" -> fake "x.y.z"
  v6p: Table;                // "g0:g1:g2:g3" -> fake /64 number (hex)
  v6a: Table;                // full address -> fake
  v6n: Record<string, number>;
  ll: Table;                 // link-local address -> fake
  mac: Table;
  fqdn: Table;
  host: Table;               // lower-case name -> fw-NN
  user: Table;               // lower-case account or e-mail -> user-NN / user-NN@example.net
  group: Table;              // lower-case firewall group name -> group-NN
  cluster: Table;            // lower-case cluster name -> cluster-NN
  device: Table;             // lower-case lease / reservation host name -> device-NN
  opaque: Table;             // a personal identifier (client id, chat id, room id) -> id-NN
}

function emptyState(): MaskState {
  return { v4: {}, v6p: {}, v6a: {}, v6n: {}, ll: {}, mac: {}, fqdn: {}, host: {}, user: {}, group: {}, cluster: {}, device: {}, opaque: {} };
}

const pad = (n: number) => String(n).padStart(2, "0");
const count = (table: object) => Object.keys(table).length;

const V4_POOL = ["192.0.2", "198.51.100", "203.0.113"];
function fakeV4Prefix(index: number): string {
  if (index < V4_POOL.length) return V4_POOL[index];
  const k = index - V4_POOL.length;
  if (k < 512) return `198.${18 + (k >> 8)}.${k & 255}`;
  const j = k - 512;
  return `100.${64 + ((j >> 8) & 63)}.${j & 255}`;
}

const hex = (n: number) => n.toString(16);

export function parseIPv6(text: string): number[] | null {
  if (!/^[0-9a-f:]+$/i.test(text) || text.includes(":::")) return null;
  const at = text.indexOf("::");
  if (at !== text.lastIndexOf("::")) return null;
  let head: string[];
  let tail: string[] = [];
  if (at >= 0) {
    const [h, t] = text.split("::");
    head = h ? h.split(":") : [];
    tail = t ? t.split(":") : [];
    if (head.length + tail.length > 7) return null;
  } else {
    head = text.split(":");
    if (head.length !== 8) return null;
  }
  const groups = [...head, ...tail];
  if (!groups.every((g) => /^[0-9a-f]{1,4}$/i.test(g))) return null;
  const numbers = groups.map((g) => parseInt(g, 16));
  const zeros = new Array(8 - numbers.length).fill(0);
  return [...numbers.slice(0, head.length), ...zeros, ...numbers.slice(head.length)];
}

// File extensions and words that look like a top-level domain but are not one ("config.xml", "backup.tar.gz").
// (Endings that are also country codes, such as .sh, .md or .pl, are NOT listed: a real domain left in a screenshot is worse than a file name replaced.)
const NOT_A_TLD = new Set(["xml", "json", "txt", "csv", "yaml", "yml", "php", "log", "conf", "cfg", "js", "ts", "gz", "xz", "tgz", "tar", "zip", "pem", "crt", "key", "cer", "pdf", "png", "jpg", "svg", "html", "css", "ini", "sql", "bak", "db", "rb", "tsx", "jsx", "lock", "pid", "sock", "tmp", "old", "new", "diff", "patch", "go", "exe", "bin", "img", "iso", "xsl", "xsd", "mjs", "cjs", "map", "wasm"]);
// Longer endings that are domains; every two-letter ending (country codes) counts as well.
const GENERIC_TLD = new Set(["com", "net", "org", "edu", "gov", "mil", "int", "info", "biz", "dev", "app", "io", "eu", "lan", "local", "internal", "home", "localdomain", "corp", "intranet", "arpa", "box", "test", "example", "invalid", "onion", "cloud", "online", "site", "xyz", "tech", "name", "pro", "mobi", "fritz", "intra", "private", "priv", "domain", "company", "network", "systems", "services", "email", "shop", "store", "website", "space", "live", "link"]);
// Left alone: the project's own domains, the documentation domains this module writes, and the loopback name.
const KEEP_DOMAIN = /(^|\.)(opnexus\.dev|example\.(net|com|org)|localhost|home\.arpa)$/i;

function looksLikeDomain(domain: string): boolean {
  if (KEEP_DOMAIN.test(domain)) return false;
  const tld = domain.slice(domain.lastIndexOf(".") + 1).toLowerCase();
  if (NOT_A_TLD.has(tld)) return false;
  return /^[a-z]{2}$/.test(tld) || GENERIC_TLD.has(tld);
}

const SYSTEM_ACTORS = new Set(["system", "scheduler", "opnexus", "auto", "automatic", "-"]);
// Fields that hold an account or an e-mail address (whole value is replaced) and fields that hold a firewall name.
const USER_KEYS = /^(username|user_name|user|actor|email|e_mail|created_by|updated_by|requested_by|requester|approver|approved_by|decided_by|rejected_by|acknowledged_by|started_by|owner|author|reviewer|operator|last_login_user|performed_by|changed_by|deployed_by|cancelled_by|full_name|password_set_by|management_account|administrators|administrators_before)$/i;
const HOST_KEYS = /^(host_name|firewall_name|node_name|peer_name|partner_name|cluster_host|host_label)$/i;
// A cluster name (a customer's name often is in it), the `hostname` of a device (lease, reservation, override) and the identifiers of a person or a device.
const CLUSTER_KEYS = /^cluster_name$/i;
const DEVICE_KEYS = /^hostname$/i;
const PERSONAL_ID_KEYS = /^(client_id|chat_id|room_id|duid|device_id|dhcp_client_id|client_identifier)$/i;
// Fields that are identifiers, versions, enumerations or keys of the interface and are never rewritten ("26.7.10.2" must not become an address, the scope
// "admin" of a token must stay "admin"). Technical primary keys (id, uuid, *_uuid, host_id ...) are kept; personal ids are PERSONAL_ID_KEYS above.
const KEEP_KEYS = /^(role|role_key|roles|role.*|.*_role|scope|.*_scope|key|who|tier|level|permission|permissions|.*_permission|.*_permissions|i18n.*|.*_i18n|label_key|title_key|text_key|message_key|hint_key|reason_key|status|state|kind|action|type|problem_type|problem_types|area|severity|code|mode|language|theme|version|expected_version|.*_version|running|product_latest|sha256|.*_sha256|fingerprint|tls_fingerprint|.*_hash|token|id|uuid|.*_uuid)$/i;
// A key that ends in _id keeps a technical value (a UUID, a number, a digest) and gives anything else an opaque stand-in (an identifier that spells a device or a person).
const ID_SUFFIX = /_id$/i;
const TECHNICAL_ID = /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\d{1,20}|[0-9a-f]{24,})$/i;

// Names that are learned from the answers for free text must be at least this long and must not be a default name: "admin" (the default account), "OPNsense"
// (the default host name of a firewall), "root", "localhost" would otherwise be replaced in every sentence and in every enumeration (P12 M1). The whole value of
// a name FIELD is still replaced; only the search for it inside other text is limited.
const MIN_LEARNED_NAME = 4;
const STOP_NAMES = new Set(["admin", "administrator", "root", "opnsense", "localhost", "firewall", "system", "default", "guest", "user", "users", "test", "opnexus",
  "operator", "viewer", "deploy", "read", "write", "none", "null", "unknown", "online", "offline", "master", "backup", "primary", "secondary", "standby", "node", "host", "main", "local"]);

// Lists of firewall names: `hosts` (strings, or small {id, name} objects as in the audit), `host_names`, `throttled` (lease search), `compared` and
// `unreachable` (cluster comparisons). `unavailable` is a list of firewalls only in the lease search (elsewhere it names SECTIONS such as "kea"), and
// `targets` only in a link candidate (elsewhere it holds addresses): both are decided by the object that carries them, see hostListKey().
const HOST_LIST_KEYS = /^(hosts|host_names|firewalls|throttled|compared|unreachable)$/i;
// Inside the `params` of a hint (address conflicts and the like): the firewall, the partner and the cluster the sentence names.
const PARAM_HOST_KEYS = /^(host|firewall|partner|node)$/i;
const PARAM_CLUSTER_KEYS = /^cluster$/i;

/** Is `key` of object `o` a list of firewall names? */
function hostListKey(key: string, o: Record<string, unknown>): boolean {
  if (HOST_LIST_KEYS.test(key)) return Array.isArray(o[key]);
  if (key === "unavailable") return Array.isArray(o.unavailable) && Array.isArray(o.throttled);
  if (key === "targets") return Array.isArray(o.targets) && Array.isArray(o.diff);
  return false;
}

const escapeRegex = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const V4 = String.raw`(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)`;
const V6 = String.raw`(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:]|\.\w)`;
const MAC = String.raw`(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![\w:-])`;
const EMAIL = String.raw`[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+(?![\w-])`;
const FQDN = String.raw`(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w-]|\.\w)`;

/** Replaces the values; keeps its own tables so the same value gets the same stand-in. One instance per browser session. */
/** An object that describes a firewall: it has a name next to an address, a CARP role or a cluster name. */
function isHostObject(o: Record<string, unknown>): boolean {
  return typeof o.name === "string" && (typeof o.base_url === "string" || "carp_status" in o || "cluster_name" in o);
}

/** An object that describes a cluster: a name next to the list of its firewalls. */
function isClusterObject(o: Record<string, unknown>): boolean {
  return typeof o.name === "string" && !isHostObject(o) && (Array.isArray(o.hosts) || Array.isArray(o.members) || Array.isArray(o.host_ids));
}

/** A firewall account or group (1.47, B-2a) is recognised by the shape of the object: a user row of the fleet, the adopt view or the live read (`central_id` or `full_access` and `management`),
 *  a group by its source networks or its member count. Its `name` is then a person's login or a group of people, not a host. */
function fwNameKind(o: Record<string, unknown>): "account" | "group" | null {
  if (typeof o.name !== "string" || typeof o.base_url === "string") return null;
  if ("source_networks" in o) return "group";
  if ("central_id" in o) return typeof o.members === "number" ? "group" : "account";
  if ("full_access" in o && "management" in o) return "account";
  return null;
}

export class Masker {
  private state: MaskState;
  private names: string[] = [];            // learned names (MIN_LEARNED_NAME characters, no default name), for free text
  private matcher: RegExp | null = null;
  dirty = false;

  constructor(state?: Partial<MaskState>) {
    this.state = { ...emptyState(), ...(state ?? {}) };
    for (const key of [...Object.keys(this.state.host), ...Object.keys(this.state.user), ...Object.keys(this.state.group), ...Object.keys(this.state.cluster)]) this.remember(key);
  }

  exportState(): MaskState {
    return this.state;
  }

  private remember(lower: string) {
    if (lower.length >= MIN_LEARNED_NAME && !STOP_NAMES.has(lower) && !this.names.includes(lower)) {
      this.names.push(lower);
      this.matcher = null;
    }
  }

  // ── single values ──────────────────────────────────────────────────────

  maskV4(ip: string): string {
    const parts = ip.split(".").map(Number);
    if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) return ip;
    const [a, b, c, d] = parts;
    // Not an address of anybody: "this network", loopback, multicast, broadcast and the masks that start with 255.
    if (a === 0 || a === 127 || a >= 224) return ip;
    const prefix = `${a}.${b}.${c}`;
    if (!(prefix in this.state.v4)) {
      this.state.v4[prefix] = fakeV4Prefix(count(this.state.v4));
      this.dirty = true;
    }
    return `${this.state.v4[prefix]}.${d}`;
  }

  maskV6(text: string): string {
    const g = parseIPv6(text);
    if (!g) return text;
    if (g.every((x) => x === 0) || (g.slice(0, 7).every((x) => x === 0) && g[7] === 1)) return text;   // :: and ::1
    if (g[0] >= 0xff00) return text;                                                                      // multicast
    const full = g.map(hex).join(":");
    if ((g[0] & 0xffc0) === 0xfe80) {
      if (!(full in this.state.ll)) { this.state.ll[full] = `fe80::${count(this.state.ll) + 1}`; this.dirty = true; }
      return this.state.ll[full];
    }
    if (full in this.state.v6a) return this.state.v6a[full];
    const p64 = g.slice(0, 4).map(hex).join(":");
    if (!(p64 in this.state.v6p)) this.state.v6p[p64] = hex(count(this.state.v6p) + 1);
    const iidZero = g.slice(4).every((x) => x === 0);
    const n = (this.state.v6n[p64] ?? 0) + (iidZero ? 0 : 1);
    this.state.v6n[p64] = n;
    this.state.v6a[full] = iidZero ? `2001:db8:${this.state.v6p[p64]}::` : `2001:db8:${this.state.v6p[p64]}::${hex(n)}`;
    this.dirty = true;
    return this.state.v6a[full];
  }

  maskMac(mac: string): string {
    const key = mac.toLowerCase().replace(/-/g, ":");
    if (!(key in this.state.mac)) {
      const n = count(this.state.mac);
      this.state.mac[key] = `00:00:5e:${((n >> 16) & 255).toString(16).padStart(2, "0")}:${(0x53 + ((n >> 8) & 255)).toString(16).padStart(2, "0")}:${(n & 255).toString(16).padStart(2, "0")}`;
      this.dirty = true;
    }
    return this.state.mac[key];
  }

  maskDomain(domain: string): string {
    const key = domain.toLowerCase();
    if (!(key in this.state.fqdn)) {
      this.state.fqdn[key] = `host-${pad(count(this.state.fqdn) + 1)}.example.net`;
      this.dirty = true;
    }
    return this.state.fqdn[key];
  }

  maskEmail(email: string): string {
    return this.maskUser(email);
  }

  /** A firewall name, whole value. Learns it, so the same name inside free text is replaced too. */
  maskHostName(name: string): string {
    const key = name.trim().toLowerCase();
    if (!key) return name;
    if (!(key in this.state.host)) {
      this.state.host[key] = `fw-${pad(count(this.state.host) + 1)}`;
      this.remember(key);
      this.dirty = true;
    }
    return this.state.host[key];
  }

  /** A cluster name, whole value (learned for free text like a firewall name). */
  maskClusterName(name: string): string {
    const key = name.trim().toLowerCase();
    if (!key) return name;
    if (!(key in this.state.cluster)) {
      this.state.cluster[key] = `cluster-${pad(count(this.state.cluster) + 1)}`;
      this.remember(key);
      this.dirty = true;
    }
    return this.state.cluster[key];
  }

  /** The `hostname` of a device (a lease, a reservation, a host override): this field only, the name is never searched for in other text. */
  maskDeviceName(name: string): string {
    const key = name.trim().toLowerCase();
    if (!key) return name;
    if (!(key in this.state.device)) {
      this.state.device[key] = `device-${pad(count(this.state.device) + 1)}`;
      this.dirty = true;
    }
    return this.state.device[key];
  }

  /** An identifier of a person or a device (client id, chat id, room id): opaque stand-in, the same value always the same one. */
  maskPersonalId(value: string): string {
    const key = value.trim().toLowerCase();
    if (!key) return value;
    if (!(key in this.state.opaque)) {
      this.state.opaque[key] = `id-${pad(count(this.state.opaque) + 1)}`;
      this.dirty = true;
    }
    return this.state.opaque[key];
  }

  /** A link (`href`, `link`) keeps its path; the values in its query are masked like any text (a search link carries the real address or name). */
  maskLink(link: string): string {
    const at = link.indexOf("?");
    if (at < 0) return link;
    const hash = link.indexOf("#", at);
    const query = link.slice(at + 1, hash < 0 ? undefined : hash);
    let changed = false;
    const pairs: [string, string][] = [];
    for (const [k, v] of new URLSearchParams(query)) {
      const masked = this.maskText(v);
      if (masked !== v) changed = true;
      pairs.push([k, masked]);
    }
    if (!changed) return link;
    return `${link.slice(0, at)}?${new URLSearchParams(pairs).toString()}${hash < 0 ? "" : link.slice(hash)}`;
  }

  /** The name of a firewall group, whole value (learned for free text like an account name). */
  maskGroupName(name: string): string {
    const key = name.trim().toLowerCase();
    if (!key) return name;
    if (!(key in this.state.group)) {
      this.state.group[key] = `group-${pad(count(this.state.group) + 1)}`;
      this.remember(key);
      this.dirty = true;
    }
    return this.state.group[key];
  }

  /** An account name or an e-mail address, whole value. System actors stay as they are. */
  maskUser(name: string): string {
    const key = name.trim().toLowerCase();
    if (!key || SYSTEM_ACTORS.has(key)) return name;
    if (!(key in this.state.user)) {
      const label = `user-${pad(count(this.state.user) + 1)}`;
      this.state.user[key] = key.includes("@") ? `${label}@example.net` : label;
      this.remember(key);
      this.dirty = true;
    }
    return this.state.user[key];
  }

  // ── text ───────────────────────────────────────────────────────────────

  private regex(): RegExp {
    if (this.matcher) return this.matcher;
    const sorted = [...this.names].sort((a, b) => b.length - a.length).map(escapeRegex);
    const name = sorted.length ? `|(?<name>${sorted.join("|")})(?![\\w-]|\\.\\w)` : "";
    // The character in front of a value must not belong to a longer word or number; it is part of the match and written back.
    this.matcher = new RegExp(String.raw`(^|[^\w.])(?:(?<email>${EMAIL})|(?<mac>${MAC})|(?<v6>${V6})|(?<v4>${V4})${name}|(?<fqdn>${FQDN}))`, "gi");
    return this.matcher;
  }

  /** Replaces addresses, domains, MACs, e-mail addresses and the names learned so far inside a text. */
  maskText(text: string): string {
    if (text.length < 3) return text;
    return text.replace(this.regex(), (whole, lead: string, ...rest: unknown[]) => {
      const groups = rest[rest.length - 1] as Record<string, string | undefined>;
      if (groups.email) return lead + this.maskEmail(groups.email);
      if (groups.mac) return lead + this.maskMac(groups.mac);
      if (groups.v6) return lead + this.maskV6(groups.v6);
      if (groups.v4) return lead + this.maskV4(groups.v4);
      if (groups.name) {
        const key = groups.name.toLowerCase();
        return lead + (this.state.host[key] ?? this.state.user[key] ?? this.state.group[key] ?? this.state.cluster[key] ?? groups.name);
      }
      if (groups.fqdn) return looksLikeDomain(groups.fqdn) ? lead + this.maskDomain(groups.fqdn) : whole;
      return whole;
    });
  }

  // ── whole answers ──────────────────────────────────────────────────────

  /** First pass over an answer: learn which strings are firewall names and which are accounts, so a name that appears in free text
   *  before the field that names it is replaced as well. */
  learn(value: unknown, key?: string, ctx: { parent?: string; hostList?: boolean; listItem?: boolean } = {}): void {
    if (typeof value === "string") {
      if (ctx.hostList) { if (!TECHNICAL_ID.test(value)) this.maskHostName(value); }
      else if (key && HOST_KEYS.test(key)) this.maskHostName(value);
      else if (key && CLUSTER_KEYS.test(key)) this.maskClusterName(value);
      else if (ctx.parent === "params" && key && PARAM_HOST_KEYS.test(key)) this.maskHostName(value);
      else if (ctx.parent === "params" && key && PARAM_CLUSTER_KEYS.test(key)) this.maskClusterName(value);
      else if (key && USER_KEYS.test(key)) this.maskUser(value);
      return;
    }
    if (Array.isArray(value)) {
      for (const item of value) this.learn(item, key, { parent: ctx.parent, hostList: ctx.hostList && !Array.isArray(item), listItem: ctx.hostList && key === "hosts" });
      return;
    }
    if (value && typeof value === "object") {
      const o = value as Record<string, unknown>;
      if (isHostObject(o) || (ctx.listItem && typeof o.name === "string")) this.maskHostName(o.name as string);
      else if (isClusterObject(o)) this.maskClusterName(o.name as string);
      else {
        const fw = fwNameKind(o);
        if (fw === "group") this.maskGroupName(o.name as string);
        else if (fw === "account") this.maskUser(o.name as string);
      }
      this.learnEntity(o);
      for (const [k, v] of Object.entries(o)) this.learn(v, k, { parent: key, hostList: hostListKey(k, o) });
    }
  }

  /** An audit row names the object it is about: a firewall or an account when its kind says so. */
  private learnEntity(o: Record<string, unknown>): void {
    if (typeof o.entity_name !== "string") return;
    if (o.kind === "host") this.maskHostName(o.entity_name);
    else if (o.kind === "user") this.maskUser(o.entity_name);
  }

  private maskWalk(value: unknown, key: string | undefined, host: boolean, cluster: boolean, memo: Map<string, string>, ctx: { parent?: string; hostList?: boolean; listItem?: boolean } = {}): unknown {
    if (typeof value === "string") {
      if (ctx.hostList && !TECHNICAL_ID.test(value)) return this.maskHostName(value);
      if (key && PERSONAL_ID_KEYS.test(key)) return this.maskPersonalId(value);
      if (key && (key === "href" || key === "link")) return this.maskLink(value);
      if (key && ID_SUFFIX.test(key) && !KEEP_KEYS.test(key)) return TECHNICAL_ID.test(value) ? value : this.maskPersonalId(value);
      if (key && KEEP_KEYS.test(key)) return value;
      if (key && HOST_KEYS.test(key)) return this.maskHostName(value);
      if (key && CLUSTER_KEYS.test(key)) return this.maskClusterName(value);
      if (ctx.parent === "params" && key && PARAM_HOST_KEYS.test(key)) return this.maskHostName(value);
      if (ctx.parent === "params" && key && PARAM_CLUSTER_KEYS.test(key)) return this.maskClusterName(value);
      if (key && DEVICE_KEYS.test(key)) return this.maskDeviceName(value);
      if (host && key === "name") return this.maskHostName(value);
      if (cluster && key === "name") return this.maskClusterName(value);
      if (key && USER_KEYS.test(key)) return value.includes("@") ? this.maskEmail(value) : this.maskUser(value);
      return this.maskText(value);
    }
    if (Array.isArray(value)) {
      return value.map((item) => this.maskWalk(item, key, false, false, memo, { parent: ctx.parent, hostList: ctx.hostList && !Array.isArray(item), listItem: ctx.hostList && key === "hosts" }));
    }
    if (value && typeof value === "object") {
      const o = value as Record<string, unknown>;
      const isHost = isHostObject(o) || (ctx.listItem === true && typeof o.name === "string");
      const isCluster = !isHost && isClusterObject(o);
      const entity = typeof o.entity_name === "string" ? o.kind : undefined;
      const fwKind = !isHost && !isCluster ? fwNameKind(o) : null;
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(o)) {
        let masked = memo.get(k);
        if (masked === undefined) { masked = this.maskText(k); memo.set(k, masked); }
        if (k === "entity_name" && typeof v === "string" && (entity === "host" || entity === "user")) {
          out[masked] = entity === "host" ? this.maskHostName(v) : this.maskUser(v);
          continue;
        }
        if (k === "name" && fwKind && typeof v === "string") {
          out[masked] = fwKind === "group" ? this.maskGroupName(v) : this.maskUser(v);
          continue;
        }
        out[masked] = this.maskWalk(v, k, isHost, isCluster, memo, { parent: key, hostList: hostListKey(k, o) });
      }
      return out;
    }
    return value;
  }

  /** A JSON answer with everything replaced; the input is not changed. */
  maskValue<T>(value: T): T {
    this.learn(value);
    return this.maskWalk(value, undefined, false, false, new Map()) as T;
  }
}

// ── the switch and the session's tables ──────────────────────────────────

let masker: Masker | null = null;

function loadMasker(): Masker {
  if (masker) return masker;
  let state: Partial<MaskState> | undefined;
  try {
    const raw = sessionStorage.getItem(PRESENTATION_MAP_KEY);
    if (raw) state = JSON.parse(raw);
  } catch {
    // a table that cannot be read starts again; the stand-ins of an earlier page may differ then
  }
  masker = new Masker(state);
  return masker;
}

function saveMasker(m: Masker) {
  if (!m.dirty) return;
  m.dirty = false;
  try { sessionStorage.setItem(PRESENTATION_MAP_KEY, JSON.stringify(m.exportState())); } catch { /* storage full or blocked: the stand-ins stay stable for this page only */ }
}

/** Forgets the session's stand-in tables (sign-out, P12 N-3): the table maps every real value to its stand-in, so it must not outlive the session. */
export function forgetPresentationMap(): void {
  masker = null;
  priming = null;
  primeFailedAt = 0;
  try { sessionStorage.removeItem(PRESENTATION_MAP_KEY); sessionStorage.removeItem(PRESENTATION_PRIMED_KEY); } catch { /* storage blocked: nothing was kept */ }
}

let priming: Promise<void> | null = null;
let primeFailedAt = 0;
const PRIME_RETRY_MS = 5000;

/** Reads the firewall list of the instance once per session (`load` returns the raw answer of GET /hosts) and learns the names, so a name that a
 *  page shows before any other page has named it (the audit, the address overview) is replaced in free text as well. The fields that name a
 *  firewall are replaced whether the name is known or not; this covers the sentences. A failure (not signed in, no right to read hosts) is not an
 *  error: the next request tries again after a few seconds. */
export function primeHostNames(load: () => Promise<unknown>): Promise<void> {
  if (!isPresentationActive()) return Promise.resolve();
  try { if (sessionStorage.getItem(PRESENTATION_PRIMED_KEY) === "1") return Promise.resolve(); } catch { /* storage blocked: read once per page load */ }
  if (priming) return priming;
  if (primeFailedAt && Date.now() - primeFailedAt < PRIME_RETRY_MS) return Promise.resolve();
  priming = (async () => {
    try {
      const m = loadMasker();
      m.learn(await load());
      saveMasker(m);
      try { sessionStorage.setItem(PRESENTATION_PRIMED_KEY, "1"); } catch { /* storage blocked */ }
    } catch {
      primeFailedAt = Date.now();
      priming = null;
    }
  })();
  return priming;
}

export function isPresentationActive(): boolean {
  if (typeof window === "undefined") return false;
  try { return localStorage.getItem(PRESENTATION_STORAGE_KEY) === "1"; } catch { return false; }
}

/** Another tab turned the mode on or off (the `storage` event reaches every OTHER tab of the browser): this tab holds data drawn the old way, so it
 *  reloads and shows the new state at once instead of the band over real values. Returns the function that stops listening. */
export function reloadOnPresentationChange(): () => void {
  if (typeof window === "undefined") return () => undefined;
  const onStorage = (event: StorageEvent) => { if (event.key === PRESENTATION_STORAGE_KEY) window.location.reload(); };
  window.addEventListener("storage", onStorage);
  return () => window.removeEventListener("storage", onStorage);
}

/** Turns the mode on or off. Pages that were drawn before show real values, so the caller reloads afterwards (togglePresentation does). */
export function setPresentationActive(on: boolean): void {
  try {
    if (on) localStorage.setItem(PRESENTATION_STORAGE_KEY, "1");
    else {
      localStorage.removeItem(PRESENTATION_STORAGE_KEY);
      sessionStorage.removeItem(PRESENTATION_MAP_KEY);
      sessionStorage.removeItem(PRESENTATION_PRIMED_KEY);
      masker = null;
      priming = null;
      primeFailedAt = 0;
    }
  } catch { /* storage blocked: the switch cannot be kept */ }
  if (typeof window !== "undefined") window.dispatchEvent(new Event(PRESENTATION_EVENT));
}

export function togglePresentation(): void {
  setPresentationActive(!isPresentationActive());
  if (typeof window !== "undefined") window.location.reload();
}

/** An answer of the API as the page may show it: unchanged while the mode is off. */
export function maskResponse<T>(data: T): T {
  if (!isPresentationActive() || data === undefined || data === null) return data;
  const m = loadMasker();
  const out = m.maskValue(data);
  saveMasker(m);
  return out;
}

/** A text (an error message, a detail line) as it may be shown: unchanged while the mode is off. */
export function maskDisplayText(text: string): string {
  if (!isPresentationActive()) return text;
  const m = loadMasker();
  const out = m.maskText(text);
  saveMasker(m);
  return out;
}

/** Alt+Shift+P. Not Ctrl+Shift+P (a private window in Firefox) and not a single letter (typing must never switch it). `code` is used so a
 *  keyboard layout that writes another character with Alt still works. */
export function isPresentationShortcut(e: Pick<KeyboardEvent, "altKey" | "shiftKey" | "ctrlKey" | "metaKey" | "code" | "repeat">): boolean {
  return e.altKey && e.shiftKey && !e.ctrlKey && !e.metaKey && !e.repeat && e.code === "KeyP";
}

/** Only for tests: forget the session's tables. */
export function resetPresentationForTests(): void {
  masker = null;
  priming = null;
  primeFailedAt = 0;
  try { sessionStorage.removeItem(PRESENTATION_MAP_KEY); sessionStorage.removeItem(PRESENTATION_PRIMED_KEY); localStorage.removeItem(PRESENTATION_STORAGE_KEY); } catch { /* ignore */ }
}
