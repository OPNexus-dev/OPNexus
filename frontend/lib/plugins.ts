// Types and pure helpers of the plugin inventory and the IDS status (1.46, package P2). Read only.
// The types mirror backend/app/schemas/plugin_inventory.py; the helpers are pure so they can be tested without a browser.

export type ReadStatus = "ok" | "forbidden" | "unavailable";
export type ReadReason = "timeout" | "connect" | "http" | "unusable";
export type CellState = "installed" | "configured_missing" | "absent" | "unknown";
export type PluginFlag = "pair_missing" | "pair_version" | "pair_locked" | "fleet_version" | "configured_missing";

export interface PluginCell { state: CellState; version: string; locked: boolean }
export interface PluginRow { name: string; comment: string; cells: Record<string, PluginCell>; flags: PluginFlag[] }
export interface PluginHost {
  host_id: string; host_name: string; cluster_name: string | null; status: ReadStatus; privilege: string | null; reason?: ReadReason | null; fetched_at: string | null; installed: number;
}
export interface PairFindingHost { host_id: string; host_name: string; state: CellState; version: string; locked: boolean }
export type PairKind = "missing" | "version" | "locked" | "unreadable";
export interface PairFinding { cluster_name: string; kind: PairKind; plugin: string; hosts: PairFindingHost[] }
export interface PluginFleet { hosts: PluginHost[]; plugins: PluginRow[]; findings: PairFinding[]; privilege: string }

export type SectionState = "ok" | "forbidden" | "unavailable" | "skipped";
export interface IdsRuleset { name: string; filename: string; enabled: boolean; updated: string | null }
export interface IdsState {
  host_id: string; host_name: string; cluster_name: string | null; status: ReadStatus; privilege: string | null; fetched_at: string | null;
  sections: Record<string, SectionState>;
  /** status "ok", but a part did not answer: its values are missing, not zero */
  partial: boolean;
  /** why a part with state "unavailable" is missing */
  reasons: Record<string, ReadReason>;
  service: "running" | "stopped" | "disabled" | "unknown" | null;
  enabled: boolean | null; mode: "ids" | "ips" | "unknown" | null; mode_name: string; interfaces: string[]; promiscuous: boolean | null;
  pattern_matcher: string; detect_profile: string; update_scheduled: boolean | null;
  rulesets: IdsRuleset[]; rulesets_total: number | null; rulesets_enabled: number | null; rulesets_not_downloaded: number | null;
  rules_updated: string | null; rules_age_days: number | null; rules_enabled: number | null;
  policies_total: number | null; policies_enabled: number | null; policies_drop: number | null;
}
export type IdsFindingKind = "not_comparable" | "enabled_differs" | "mode_differs" | "rulesets_differ" | "rules_stale" | "rules_missing" | "not_running";
export interface IdsFinding { kind: IdsFindingKind; cluster_name: string | null; host_ids: string[]; host_names: string[] }
export interface IdsFleet { hosts: IdsState[]; findings: IdsFinding[]; privilege: string; stale_days: number }

/**
 * The parts of an IDS card that are missing although the firewall answered, grouped by cause: "timeout" (it was busy, for instance rebuilding its rule cache)
 * and "other". The rule count is only asked when the settings were read, so it is missing along with them.
 */
export function missingIdsParts(state: Pick<IdsState, "partial" | "sections" | "reasons">): { timeout: string[]; other: string[] } {
  const out = { timeout: [] as string[], other: [] as string[] };
  if (!state.partial) return out;
  for (const part of ["service", "settings", "rulesets", "policies", "rules"]) {
    const missing = state.sections[part] === "unavailable" || (part === "rules" && state.sections.rules === "skipped" && state.sections.settings === "unavailable");
    if (!missing) continue;
    const reason = part === "rules" && state.sections.rules === "skipped" ? state.reasons.settings : state.reasons[part];
    (reason === "timeout" ? out.timeout : out.other).push(part);
  }
  return out;
}

/** Flags that concern the nodes of one HA pair: they are the ones that matter, the others are information. */
export const PAIR_FLAGS: PluginFlag[] = ["pair_missing", "pair_version", "pair_locked"];

export function isPairFlagged(row: PluginRow): boolean {
  return row.flags.some((f) => PAIR_FLAGS.includes(f));
}

/** The rows the matrix shows: with `onlyDiffs` the flagged ones, with a query the plugins whose name or comment contains it (no case). */
export function visiblePluginRows(rows: PluginRow[], onlyDiffs: boolean, query: string): PluginRow[] {
  const q = query.trim().toLowerCase();
  return rows.filter((r) => (!onlyDiffs || r.flags.length > 0) && (!q || r.name.toLowerCase().includes(q) || r.comment.toLowerCase().includes(q)));
}

/** The hosts of a pair finding that have the plugin, and those that do not (for the sentence "installed on A, missing on B"). */
export function splitFindingHosts(f: PairFinding): { on: string[]; off: string[]; locked: string[]; unlocked: string[]; versions: string } {
  const on = f.hosts.filter((h) => h.state === "installed");
  return {
    on: on.map((h) => h.host_name),
    off: f.hosts.filter((h) => h.state !== "installed").map((h) => h.host_name),
    locked: on.filter((h) => h.locked).map((h) => h.host_name),
    unlocked: on.filter((h) => !h.locked).map((h) => h.host_name),
    versions: on.map((h) => `${h.host_name} ${h.version}`).join(", "),
  };
}

/** Number of differences found inside the pairs of a plugin fleet (the unreadable-node notes do not count as a difference). */
export function pairDifferenceCount(fleet: PluginFleet | null, ids: IdsFleet | null): number {
  const plugins = fleet ? fleet.findings.filter((f) => f.kind !== "unreadable").length : 0;
  const idsCount = ids ? ids.findings.filter((f) => ["enabled_differs", "mode_differs", "rulesets_differ"].includes(f.kind)).length : 0;
  return plugins + idsCount;
}

