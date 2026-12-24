/**
 * The catalog of the dashboard (1.47, A-15): which tiles and cards exist, the right each one needs and the factory layout.
 *
 * One place in the code. The backend keeps the same keys in `app/services/dashboard_layout_service.py` (`TILE_KEYS`, `CARD_KEYS`, `FACTORY_LAYOUT_V1`);
 * `scripts/check_dashboard_cards.py` compares both and checks that every entry has its texts in both languages. Keys are never renamed.
 *
 * Adding a card later (`baseline_drift` came with A-5, `reports_due` with A-8):
 *   1. the package brings its own endpoint with its own right (never a field on `/api/dashboard`),
 *   2. set `ready: true` here, add the key to `CARD_KEYS` in the backend service, a component in `components/dashboard/` and its line in `cardViews.tsx`,
 *   3. texts `dashboard.cards.<key>` in en.json, then de.json.
 * A new card is off ab Werk: it is in no stored layout and in `FACTORY_LAYOUT_V1` never, so it appears only under "Add cards".
 */

export type TileKey = "hosts" | "online" | "pending" | "warnings" | "approvals";
export type CardKey = "fleet" | "gateways" | "posture" | "pending" | "warnings" | "activity" | "approvals" | "baseline_drift" | "reports_due";

export interface CatalogEntry {
  key: string;
  /** The title in the catalog (en.json / de.json). */
  titleKey: string;
  /** The rights that show the content; one of them is enough. `null`: the right of the page itself (hosts.read), which `PageLocked` already checks. */
  permissions: readonly string[] | null;
  /** False while the data source does not exist yet: such an entry is not offered and the server does not accept it. */
  ready: boolean;
}

export const TILE_CATALOG: readonly CatalogEntry[] = [
  { key: "hosts", titleKey: "dashboard.managedHosts", permissions: null, ready: true },
  { key: "online", titleKey: "dashboard.online", permissions: null, ready: true },
  { key: "pending", titleKey: "dashboard.pendingActions", permissions: ["policy.read", "vpn.read", "maintenance.read"], ready: true },
  { key: "warnings", titleKey: "dashboard.securityWarnings", permissions: ["notifications.read", "maintenance.read"], ready: true },
  { key: "approvals", titleKey: "dashboard.cards.approvals", permissions: ["approvals.read"], ready: true },
];

export const CARD_CATALOG: readonly CatalogEntry[] = [
  { key: "fleet", titleKey: "dashboard.fleetHealth", permissions: null, ready: true },
  { key: "gateways", titleKey: "dashboard.gateways", permissions: null, ready: true },
  { key: "posture", titleKey: "dashboard.securityPosture", permissions: ["security.read"], ready: true },
  { key: "pending", titleKey: "dashboard.pendingActions", permissions: ["policy.read", "vpn.read", "maintenance.read"], ready: true },
  { key: "warnings", titleKey: "dashboard.securityAndExpiryWarnings", permissions: ["notifications.read", "maintenance.read"], ready: true },
  { key: "activity", titleKey: "dashboard.activity", permissions: ["audit.read"], ready: true },
  { key: "approvals", titleKey: "dashboard.cards.approvals", permissions: ["approvals.read"], ready: true },
  // `baseline_drift` (A-5, `GET /api/baselines`, backups.read) and `reports_due` (A-8, right reports.read) came after the first dashboard: off ab Werk.
  { key: "baseline_drift", titleKey: "dashboard.cards.baseline_drift", permissions: ["backups.read"], ready: true },
  { key: "reports_due", titleKey: "dashboard.cards.reports_due", permissions: ["reports.read"], ready: true },
];

export const TILE_KEYS: readonly string[] = TILE_CATALOG.filter((c) => c.ready).map((c) => c.key);
export const CARD_KEYS: readonly string[] = CARD_CATALOG.filter((c) => c.ready).map((c) => c.key);

export interface DashboardLayout { v: 1; tiles: string[]; cards: string[]; }
export type LayoutSource = "user" | "role" | "global" | "factory";

/** The quiet layout every account starts with. Frozen: an update never adds an entry (a later factory layout would be a `V2` and a decision). */
export const FACTORY_LAYOUT_V1: Readonly<DashboardLayout> = Object.freeze({
  v: 1 as const,
  tiles: Object.freeze(["hosts", "online", "pending", "warnings"]) as unknown as string[],
  cards: Object.freeze(["fleet", "gateways", "posture", "pending", "warnings", "activity"]) as unknown as string[],
});

export function factoryLayout(): DashboardLayout {
  return { v: 1, tiles: [...FACTORY_LAYOUT_V1.tiles], cards: [...FACTORY_LAYOUT_V1.cards] };
}

function clean(list: unknown, allowed: readonly string[]): string[] | null {
  if (!Array.isArray(list)) return null;
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of list) {
    if (typeof item !== "string" || !allowed.includes(item) || seen.has(item)) continue;   // unknown keys (a card that was removed) and doubles are dropped
    seen.add(item);
    out.push(item);
  }
  return out;
}

/** A layout from the server (or anywhere) as the page may use it: unknown keys dropped, doubles removed; `null` when it is not a layout at all. */
export function normalizeLayout(raw: unknown): DashboardLayout | null {
  if (!raw || typeof raw !== "object") return null;
  const value = raw as { v?: unknown; tiles?: unknown; cards?: unknown };
  if (value.v !== 1) return null;
  const tiles = clean(value.tiles, TILE_KEYS);
  const cards = clean(value.cards, CARD_KEYS);
  return tiles && cards ? { v: 1, tiles, cards } : null;
}

export function sameLayout(a: DashboardLayout, b: DashboardLayout): boolean {
  return a.tiles.join() === b.tiles.join() && a.cards.join() === b.cards.join();
}

/** Moves the entry to a position (0-based, clamped); the list is not changed when the key is not in it. */
export function moveTo(list: readonly string[], key: string, position: number): string[] {
  const from = list.indexOf(key);
  if (from < 0) return [...list];
  const out = list.filter((k) => k !== key);
  out.splice(Math.max(0, Math.min(out.length, position)), 0, key);
  return out;
}

export function hideEntry(list: readonly string[], key: string): string[] {
  return list.filter((k) => k !== key);
}

/** Shows an entry at the end of the list (it was off or new). */
export function showEntry(list: readonly string[], key: string): string[] {
  return list.includes(key) ? [...list] : [...list, key];
}

/** The entries that are not in the layout (hidden or new), in catalog order: what "Add cards" offers. */
export function hiddenEntries(catalog: readonly CatalogEntry[], visible: readonly string[]): CatalogEntry[] {
  return catalog.filter((c) => c.ready && !visible.includes(c.key));
}

export type EntryState = "ok" | "locked" | "unknown";

/**
 * What an entry shows for the permissions the account holds: `ok` (content), `locked` (lock row: none of its rights is held) or `unknown`
 * (the answer is not there yet: a placeholder, nothing is asked). A server that does not say what the account holds locks nothing (it decides on every request).
 */
export function entryState(entry: CatalogEntry, held: { loaded: boolean; known: boolean; permissions: ReadonlySet<string> }): EntryState {
  if (!entry.permissions) return "ok";
  if (!held.loaded) return "unknown";
  if (!held.known) return "ok";
  return entry.permissions.some((p) => held.permissions.has(p)) ? "ok" : "locked";
}
