// Configuration baselines (1.47, A-5): the types of the answers and the little logic of the pages. The server decides everything (levels, what counts, what a view
// may contain); this only orders, labels and protects: a mark that stands for a secret is never shown, whatever the server sent.

export type Level = "high" | "medium" | "low";
export const LEVELS: readonly Level[] = ["high", "medium", "low"];

/** The areas of a configuration in the order the server uses (config_sections.SECTIONS); an unknown area sorts last. */
export const AREAS = ["system", "interfaces", "rules", "nat", "aliases", "unbound", "dnsmasq", "kea", "isc", "ipsec", "openvpn", "wireguard", "certs", "users", "hasync", "ids", "other"] as const;

export type StateName = "pending" | "clean" | "drift" | "no_baseline" | "no_backup" | "stale" | "baseline_integrity" | "error" | "disabled";

export interface BaselineRecord {
  id: string;
  snapshot_id: string;
  sha256: string;
  approved_by: string;
  approved_at: string;
  note: string | null;
  active: boolean;
  deactivated_at: string | null;
  deactivated_by: string | null;
}

/** One area as the nightly comparison stored it: counts and levels, at most three generalised paths, never a value. */
export interface StoredSection {
  area: string;
  severity: Level;
  changed: number;
  added: number;
  removed: number;
  reordered: number;
  rekeyed: number;
  suppressed: number;
  truncated: boolean;
  expected: number;
  fp?: string | null;
  paths: string[];
  via_sync?: boolean;
  partner_equal?: boolean;
}

export interface BaselineState {
  state: StateName;
  code: string | null;
  severity: Level | null;
  alarm: boolean;
  generation: number;
  compared_at: string | null;
  compared_snapshot_id: string | null;
  sections: StoredSection[];
  unknown_count: number;
  sync_source: boolean | null;
  partner_name: string | null;
  duration_ms: number | null;
}

export interface AlarmMarks {
  problem_id: string;
  acknowledged_by: string | null;
  acknowledged_at: string | null;
  muted_until: string | null;
}

export interface BaselineHostRow extends BaselineState {
  host_id: string;
  name: string;
  cluster_name: string | null;
  enabled: boolean;
  baseline: BaselineRecord | null;
  marks: AlarmMarks | null;
}

export interface BaselineOverview {
  alarm_level: Level;
  counts: { high: number; medium: number; low: number; clean: number; no_baseline: number; error: number; other: number };
  hosts: BaselineHostRow[];
}

export interface BaselineDetail {
  host_id: string;
  name: string;
  cluster_name: string | null;
  enabled: boolean;
  alarm_level: Level;
  baseline: BaselineRecord | null;
  state: BaselineState;
  history: BaselineRecord[];
  marks: AlarmMarks | null;
}

export interface BaselineHistoryItem extends BaselineRecord {
  host_id: string;
  host_name: string | null;
}

export type DiffValue = string | number | boolean | null | DiffValue[] | { [key: string]: DiffValue };

export interface DiffEntry {
  id: string;
  severity: Level | "expected";
  reason: string;
  path: string;
  /** The name of the object a key in the path stands for (a rule's description): shown instead of the raw identifier. */
  label?: string;
  /** For a path without a key (a list with one item on each side): the index of the path segment `label` names (`nat/rule/target` + 1 = the rule). */
  label_at?: number;
  before?: DiffValue;
  after?: DiffValue;
  value?: DiffValue;
  was?: DiffValue;
  expected?: boolean;
  /** When OPNexus rolled this object out itself (an entry that counts as expected). */
  rolled_out_at?: string;
}

export type DiffKind = "changed" | "added" | "removed" | "reordered" | "rekeyed";
export const DIFF_KINDS: readonly DiffKind[] = ["changed", "added", "removed", "reordered", "rekeyed"];

export interface DiffSection {
  severity: Level;
  reason: string;
  counts: Record<string, number>;
  truncated: boolean;
  suppressed: number;
  values_hidden: boolean;
  changed: DiffEntry[];
  added: DiffEntry[];
  removed: DiffEntry[];
  reordered: DiffEntry[];
  rekeyed: DiffEntry[];
}

export interface BaselineDiff {
  host_id: string;
  baseline: BaselineRecord;
  snapshot_id: string;
  clean: boolean;
  sections: Record<string, DiffSection>;
  unknown: string[];
  noise_fields: string[];
  order: string[];
}

export function levelRank(level: string | null | undefined): number {
  return level === "high" ? 3 : level === "medium" ? 2 : level === "low" ? 1 : 0;
}

/** Sections worst level first, then in the order of the configuration. */
export function sortSections<T extends { area: string; severity: string }>(sections: readonly T[]): T[] {
  const place = (area: string) => { const i = (AREAS as readonly string[]).indexOf(area); return i < 0 ? AREAS.length : i; };
  return [...sections].sort((a, b) => levelRank(b.severity) - levelRank(a.severity) || place(a.area) - place(b.area));
}

export const levelTone = (level: string | null | undefined): "danger" | "warning" | "info" | "neutral" =>
  level === "high" ? "danger" : level === "medium" ? "warning" : level === "low" ? "info" : "neutral";

/** A symbol next to the word, so that the level is never told by a colour alone. */
export const LEVEL_SYMBOL: Record<Level, string> = { high: "▲▲", medium: "▲", low: "▽" };

export const stateTone = (state: string): "success" | "danger" | "warning" | "neutral" =>
  state === "clean" ? "success" : state === "drift" || state === "baseline_integrity" ? "danger" : state === "error" || state === "stale" || state === "no_backup" ? "warning" : "neutral";

/** What the areas of one comparison add up to: how many entries differ. */
export function totalEntries(section: Pick<StoredSection, "changed" | "added" | "removed" | "reordered" | "rekeyed">): number {
  return section.changed + section.added + section.removed + section.reordered + section.rekeyed;
}

const MARK = /‹[0-9a-f]{12}›/;
export const SECRET_PLACEHOLDER = "‹secret›";

/** True for what stands for a secret (the server replaces the marks by a constant; this is the second lock). */
export function isSecret(value: DiffValue | undefined): boolean {
  return typeof value === "string" && (value === SECRET_PLACEHOLDER || MARK.test(value));
}

/** A value for a cell: text as it is, a secret as `null` (the cell says "secret changed"), a subtree as indented lines. */
export function valueLines(value: DiffValue | undefined, depth = 0, show?: (field: string, value: unknown) => string | null): string[] {
  if (value === undefined || value === null) return [];
  if (isSecret(value)) return [];
  if (Array.isArray(value)) return value.flatMap((v) => valueLines(v, depth, show));
  if (typeof value === "object") {
    return Object.entries(value).flatMap(([k, v]) => (isSecret(v as DiffValue) ? [`${"  ".repeat(depth)}${k}: ${SECRET_PLACEHOLDER}`] : typeof v === "object" && v !== null ? [`${"  ".repeat(depth)}${k}:`, ...valueLines(v as DiffValue, depth + 1, show)] : [`${"  ".repeat(depth)}${k}: ${show?.(k, v) ?? String(v)}`]));
  }
  return [String(value)];
}

/** The name of the field a path ends in (`nat/rule[uuid]/destination_port` gives `destination_port`; a path that ends in a key `[uuid]` names an object, no field: ""). */
export function pathField(path: string): string {
  const last = path.split("/").pop() ?? "";
  return last.includes("[") ? "" : last;
}

/** The name of a field of the fix preview (`destination.port`, `disabled`) for a person: every part of the dotted name in the words of the page, joined by a chevron. */
export function fixFieldLabel(field: string, words: PathWords = {}): string {
  return field.split(".").map((part) => (words.word && /^[A-Za-z_][A-Za-z0-9_-]*$/.test(part) ? words.word(part) : null) ?? part).join(" \u203a ");
}

const SUMMARY_NAME = ["description", "descr", "name"];
const SUMMARY_ACTION = ["action", "type"];

function summaryText(v: DiffValue | undefined): string | null {
  if (typeof v === "string" || typeof v === "number") return String(v) === "" ? null : String(v);
  if (v && typeof v === "object" && !Array.isArray(v)) {
    if ("any" in v) return "any";
    for (const k of ["network", "address", "net"]) { const x = (v as Record<string, DiffValue>)[k]; if (typeof x === "string" && x !== "") return x; }
  }
  return null;
}

/** What the one-liner of a cell may leave out or has to word itself (RV6): the name is left out where the row already names the object, `external` is the word before the
 *  external address of a 1:1 NAT (the caller translates it). */
export interface SummaryOptions { omitName?: boolean; externalLabel?: string; redirectLabel?: string }

/**
 * A readable one-liner for a whole rule / port forward / 1:1 NAT in a comparison cell (RV4-V1/V2, RV6): name (unless the row names the object already), action,
 * protocol, interface and source[:port] -> destination[:port] (and the external address of a 1:1 NAT, "off" when it is disabled), or null when the value is not such an
 * object (then the cell shows the raw lines as before). Only fields that are there are used: at least the source and the destination, or one of the action and the
 * interface together with one of them, must be present, so a value that merely looks similar is not summarised. Never reads a secret: a mark is no text here.
 */
export function ruleSummary(value: DiffValue | undefined, options: SummaryOptions = {}): { text: string; disabled: boolean } | null {
  if (!value || typeof value !== "object" || Array.isArray(value) || isSecret(value as unknown as DiffValue)) return null;
  const raw = value as Record<string, DiffValue>;
  // A value may carry flat keys (`destination/network`, `destination/port`) instead of a nested object: fold them back before reading.
  const v: Record<string, DiffValue> = { ...raw };
  for (const [k, x] of Object.entries(raw)) {
    const m = /^(source|destination)\/(network|address|net|any|port)$/.exec(k);
    if (!m) continue;
    const base = (typeof v[m[1]] === "object" && v[m[1]] !== null && !Array.isArray(v[m[1]]) ? v[m[1]] : {}) as Record<string, DiffValue>;
    v[m[1]] = { ...base, [m[2]]: x } as DiffValue;
  }
  const pick = (keys: string[]) => { for (const k of keys) { const x = summaryText(v[k]); if (x && !isSecret(x)) return x; } return null; };
  const source = summaryText(v.source_net ?? v.source), destination = summaryText(v.destination_net ?? v.destination);
  const action = pick(SUMMARY_ACTION), iface = pick(["interface"]);
  const nested = (k: "source" | "destination") => summaryText((v[k] as Record<string, DiffValue> | undefined)?.port);
  const sport = nested("source") ?? pick(["source_port"]), dport = nested("destination") ?? pick(["destination_port"]);
  const proto = (() => { const x = pick(["protocol"]); return x && x.toLowerCase() !== "any" ? x : null; })();
  const name = options.omitName ? null : pick(SUMMARY_NAME);
  const off = v.enabled === "0" || v.enabled === 0 || v.disabled === "1" || v.disabled === 1;
  const withPort = (host: string | null, port: string | null) => [host ?? "?", port].filter(Boolean).join(":");
  // A port forward of the model based list has no source and no action but a target (and a local port): "name · protocol · interface · destination -> target:port".
  const target = pick(["target"]);
  if (target && iface && !(source && destination)) {
    const lp = pick(["local-port", "local_port"]);
    const parts = [name, proto, iface].filter((x): x is string => !!x);
    const to = lp ? `${target}:${lp}` : target;
    // With the page's word the redirect is a part of its own ("... \u00b7 redirects to target:port", RV7 B3: the real 26.x entry takes this branch); without it an arrow joins the two.
    const rest = options.redirectLabel ? [withPort(destination, dport), `${options.redirectLabel} ${to}`] : [`${withPort(destination, dport)} \u2192 ${to}`];
    return { text: [...parts, ...rest].join(" \u00b7 "), disabled: off };
  }
  if (!(source && destination) && !(action && iface && (source || destination))) return null;
  const parts = [name, action, proto, iface].filter((x): x is string => !!x);
  const flow = [withPort(source, sport), withPort(destination, dport)].join(" \u2192 ");
  const external = pick(["external"]);
  const tail = external ? [`${options.externalLabel ? options.externalLabel + " " : ""}${external}`] : [];
  // A port forward / outbound NAT rule of the legacy list carries the address it redirects to: without it a change of the target by hand cannot be seen in the line (RV7).
  if (target && !external) {
    const lp = pick(["local-port", "local_port"]);
    tail.push(`${options.redirectLabel ? options.redirectLabel + " " : "\u2192 "}${lp ? `${target}:${lp}` : target}`);
  }
  return { text: [...parts, flow, ...tail].join(" \u00b7 "), disabled: off };
}

/** The text of an `unknown` area path or a stored path for a screen reader: the slashes are only separators. */
export const pathText = (path: string): string => path.replace(/\//g, " › ");

/** What the path display may translate: `word` turns a name of the path (`rule`, `nat`, `target`) into the word of the page's language (null: keep it), `quotes` are the
 *  quotation marks around the name of the object (English “…”, German „…“). */
export interface PathWords { word?: (name: string) => string | null; quotes?: [string, string] }

/** The path for a person: the LAST item key `[identifier]` becomes the name of the object (`rule “ALLOW ANY” › description`), other keys are dropped; without a name the key stays
 *  (a path without a name is still readable). The identifier is kept as `detail` for a tooltip. With `words` the names of the path come in the language of the page (RV7: German
 *  `NAT › Regel „Name“ › Ziel`); a name the catalog does not know stays as it is. */
export function pathDisplay(path: string, label?: string | null, words: PathWords = {}, labelAt?: number): { text: string; detail: string | null } {
  const keys = [...path.matchAll(/\[([^\]]*)\]/g)].map((m) => m[1]);
  const [open, close] = words.quotes ?? ["\u201c", "\u201d"];
  const say = (name: string) => (words.word && /^[A-Za-z_][A-Za-z0-9_-]*$/.test(name) ? words.word(name) : null) ?? name;
  if (label && keys.length === 0 && labelAt !== undefined) {         // RV9 B3: a path without a key, the name belongs to the segment the server says
    return { text: path.split("/").map((part, i) => say(part) + (i === labelAt ? ` ${open}${label}${close}` : "")).join(" \u203a "), detail: null };
  }
  if (!label || keys.length === 0) return { text: path.split("/").map((part) => (part.includes("[") ? part : say(part))).join(" \u203a "), detail: null };
  const parts: string[] = [];
  const segments = [...path.matchAll(/([^/[\]]+)(?:\[([^\]]*)\])?/g)];
  segments.forEach((m, i) => {
    const named = m[2] !== undefined && i === segments.map((x) => x[2] !== undefined).lastIndexOf(true);
    parts.push(say(m[1]) + (named ? ` ${open}${label}${close}` : ""));
  });
  return { text: parts.join(" \u203a "), detail: keys[keys.length - 1] };
}

/** The areas a firewall row shows as chips: the ones with an entry that differs (or a list that was shortened), worst first. */
export function deviatingSections<T extends StoredSection>(sections: readonly T[]): T[] {
  return sortSections(sections.filter((s) => totalEntries(s) > 0 || s.truncated));
}

/** What the page names a state of the overview: a firewall that is off has no state of its own worth showing. */
export function shownState(row: Pick<BaselineHostRow, "state" | "baseline" | "enabled">): StateName {
  return row.baseline === null && row.state !== "baseline_integrity" ? "no_baseline" : row.state;
}

/** The time a backup was taken, read from its id (a UTC time stamp, `20261219T010203123456.xml`); null for an id that does not look like one. */
export function snapshotTime(id: string | null | undefined): string | null {
  const m = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})/.exec(id ?? "");
  return m ? `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z` : null;
}


// ── Fix a deviation (1.47, A-12) ──────────────────────────────────────────────────────────────────────────────────────────────────
// The server decides what can be fixed (`GET .../baseline/fix-plan`) and why not; this only shows it. The plan has no value; the preview (read from the firewall)
// has the fields that would change.

export type FixWay = "reassert" | "network_batch" | "none";

/** One deviation of the comparison with what can be done about it; `id` is the id of the entry on the page. */
export interface FixEntry {
  id: string;
  area: string;
  change: DiffKind;
  path: string;
  kind: string;
  way: FixWay;
  reason: string | null;
  action_id: string | null;
}

/** An object OPNexus rolled out and that would be written back. */
export interface FixAction { id: string; kind: string; object_id: string; title: string; entry_ids: string[] }
/** A DNS object whose rows would become a batch change (set, add or del). */
export interface FixNetworkAction { id: string; kind: string; op: "set" | "add" | "del"; title: string; entry_ids: string[] }

/** An object that waits for its confirmation on this firewall (a fix or an ordinary roll-out); `fix_id` when a fix wrote it. */
export interface PendingConfirmation { kind: string; title: string; deadline: string; object_id: string; fix_id: string | null }

export interface FixPlan {
  host_id: string;
  baseline_id: string;
  snapshot_id: string;
  entries: FixEntry[];
  actions: FixAction[];
  network_actions: FixNetworkAction[];
  other: number;
  capped: number;
  fingerprint: string;
  max_actions: number;
  pending?: PendingConfirmation[];
}

/** The page of the object where an ordinary roll-out is confirmed. */
export const OBJECT_PAGE: Record<string, string> = { rule: "/rules", alias: "/aliases", port_forward: "/nat", outbound_nat: "/nat/outbound", one_to_one: "/nat/one-to-one", npt: "/nat/npt" };

export interface FixProblem { code: string; params: Record<string, string> }
export interface FixField { field: string; live: string; desired: string }
export interface FixPreviewAction { id: string; kind: string; title: string; entry_ids: string[]; fields: FixField[]; risks: FixProblem[]; blocks: FixProblem[] }
export interface FixPreview { host_id: string; token: string; actions: FixPreviewAction[]; needs_acknowledge: boolean; can_execute: boolean }

export interface FixResultRow { id: string; kind: string; title: string; deployment_id: string; status: string; written: boolean; revert_deadline: string | null }
export interface FixResult {
  fix_id: string;
  status: "ok" | "partial";
  results: FixResultRow[];
  failed: ({ id: string; title: string } & FixProblem) | null;
  needs_confirmation: boolean;
  revert_deadline: string | null;
}

/** The plan's row of an entry of the page, or undefined (an entry outside the six kinds and the DNS kinds, or an expected one). */
export function fixEntryOf(plan: FixPlan | null | undefined, id: string): FixEntry | undefined {
  return plan?.entries.find((e) => e.id === id);
}

/** The action ids behind a set of selected action ids, split by the way they are written. */
export function splitSelection(plan: FixPlan | null | undefined, selected: ReadonlySet<string>): { objects: string[]; dns: string[] } {
  return {
    objects: (plan?.actions ?? []).filter((a) => selected.has(a.id)).map((a) => a.id),
    dns: (plan?.network_actions ?? []).filter((a) => selected.has(a.id)).map((a) => a.id),
  };
}
