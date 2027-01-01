// The fleet settings matrix (1.47, A-7): types of the answer and the pure helpers the page uses. The server reads the newest stored configuration of
// every firewall (nothing is asked of a firewall); the user and group rows come from a second route that needs `hosts.accounts` (personal data).

export const FLEET_AREAS = ["system", "access", "logging", "tunables", "cron", "categories", "accounts"] as const;
export type FleetArea = (typeof FLEET_AREAS)[number];
export type BackupState = "ok" | "none" | "unreadable";
export type FleetNote = "guarded_change" | "management_path";
export type FleetRowType = "text" | "bool" | "state" | "tunable" | "account";

export interface FleetHost {
  id: string;
  name: string;
  cluster: string | null;
  groups: string[];
  backup: { state: BackupState; at: string | null };
}

export interface FleetRow {
  key: string;
  area: FleetArea;
  /** "setting" for a fixed row, else the kind of the named row: tunable, syslog, cron, category, user, group. */
  kind: string;
  type: FleetRowType;
  /** The name of a named row (tunable name, user name, ...); null for a fixed row (its label comes from the catalog by `key`). */
  name: string | null;
  note: FleetNote | null;
  compare: boolean;
  /** Only firewalls with a readable backup have a cell; null = the firewall does not have this entry. */
  cells: Record<string, string | null>;
  differs: boolean;
  baseline: string | null;
  tie: boolean;
  deviating: string[];
  reference: boolean;
}

export interface FleetMatrix {
  hosts: FleetHost[];
  reference: { host_id: string; state: BackupState } | null;
  rows: FleetRow[];
  truncated: string[];
}

export interface FleetAccounts {
  rows: FleetRow[];
  truncated: string[];
}

/** Firewalls of one HA pair (same cluster name) next to each other, pairs first, the others after them; by name inside. */
export function orderHosts(hosts: FleetHost[]): FleetHost[] {
  return [...hosts].sort((a, b) => {
    if ((a.cluster === null) !== (b.cluster === null)) return a.cluster === null ? 1 : -1;
    const byCluster = (a.cluster ?? "").localeCompare(b.cluster ?? "");
    return byCluster !== 0 ? byCluster : a.name.localeCompare(b.name);
  });
}

/** The header cells above the firewall columns: consecutive firewalls of one pair share one cell (cluster null: the firewalls without a pair). */
export function clusterSpans(ordered: FleetHost[]): { cluster: string | null; count: number }[] {
  const spans: { cluster: string | null; count: number }[] = [];
  for (const host of ordered) {
    const last = spans[spans.length - 1];
    if (last && last.cluster === host.cluster) last.count += 1;
    else spans.push({ cluster: host.cluster, count: 1 });
  }
  return spans;
}

/** The choices of the "Firewalls" filter: "c:<pair>" and "g:<device group>". */
export function hostFilterOptions(hosts: FleetHost[]): { value: string; kind: "cluster" | "group"; name: string }[] {
  const clusters = [...new Set(hosts.map((h) => h.cluster).filter((c): c is string => !!c))].sort((a, b) => a.localeCompare(b));
  const groups = [...new Set(hosts.flatMap((h) => h.groups))].sort((a, b) => a.localeCompare(b));
  return [...clusters.map((name) => ({ value: `c:${name}`, kind: "cluster" as const, name })), ...groups.map((name) => ({ value: `g:${name}`, kind: "group" as const, name }))];
}

export function hostMatches(host: FleetHost, filter: string): boolean {
  if (!filter) return true;
  const name = filter.slice(2);
  return filter.startsWith("c:") ? host.cluster === name : filter.startsWith("g:") ? host.groups.includes(name) : true;
}

export interface RowFilter {
  area: string;
  query: string;
  onlyDifferences: boolean;
  /** The firewalls that are shown: a row whose marked cells are all hidden is not a difference of this view. */
  hostIds: ReadonlySet<string>;
}

/** Does the row show a difference in this view? The marking is the server's (reference firewall or majority of the whole fleet); a row counts when at least one
 *  of the firewalls that are shown is marked. */
export function differsAmong(row: FleetRow, hostIds: ReadonlySet<string>): boolean {
  return row.compare && row.differs && row.deviating.some((id) => hostIds.has(id));
}

export function visibleRows(rows: FleetRow[], filter: RowFilter, label: (row: FleetRow) => string): FleetRow[] {
  const query = filter.query.trim().toLowerCase();
  return rows.filter((row) => {
    if (filter.area && row.area !== filter.area) return false;
    if (query && !label(row).toLowerCase().includes(query)) return false;
    if (filter.onlyDifferences && !differsAmong(row, filter.hostIds)) return false;
    return true;
  });
}

/** Rows in the order of the areas (the server sorts inside an area). */
export function sortRows(rows: FleetRow[]): FleetRow[] {
  const rank = (row: FleetRow) => FLEET_AREAS.indexOf(row.area);
  return rows.map((row, index) => ({ row, index })).sort((a, b) => rank(a.row) - rank(b.row) || a.index - b.index).map((x) => x.row);
}

/** True when a backup is older than two days (the matrix then says so: it shows what the last backup held). */
export function isStale(at: string | null, now: number): boolean {
  return !!at && now - Date.parse(at) > 2 * 24 * 3600 * 1000;
}

export function isDeviating(row: FleetRow, hostId: string): boolean {
  return row.deviating.includes(hostId);
}
