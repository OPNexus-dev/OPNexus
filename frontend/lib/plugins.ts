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

/** When the inventory shown was read: the newest read of a readable firewall (null when nothing was read). */
export function lastRead(fleet: { hosts: { fetched_at: string | null }[] } | null): string | null {
  const times = (fleet?.hosts ?? []).map((h) => h.fetched_at).filter((v): v is string => !!v).sort();
  return times.length ? times[times.length - 1] : null;
}

/** How old a cached read of the IDS overview may be before the page reads again by itself when it opens. */
export const IDS_READ_MAX_AGE_MS = 3 * 60_000;

/**
 * Must the overview read the firewalls again when it opens (RV39)? The cache of the server keeps an answer for a few minutes, so the page can show the state from before a
 * roll-out that has finished since: read again when the newest read is older than a few minutes or older than the newest finished roll-out. Nothing read yet: no.
 */
export function idsReadIsStale(read: string | null, newestFinish: string | null, now: number): boolean {
  if (!read) return false;
  const at = Date.parse(read);
  if (!Number.isFinite(at)) return false;
  if (now - at > IDS_READ_MAX_AGE_MS) return true;
  const finished = newestFinish ? Date.parse(newestFinish) : NaN;
  return Number.isFinite(finished) && finished > at;
}

/** Installed on several firewalls, locked on some and not on others: the row then offers Lock AND Unlock, so the matrix says so. */
export function lockMixed(row: Pick<PluginRow, "cells">): boolean {
  const installed = Object.values(row.cells).filter((c) => c.state === "installed");
  return installed.some((c) => c.locked) && installed.some((c) => !c.locked);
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



// ── Plugin jobs (1.47, B-4 and A-14): install, remove, lock and unlock a plugin on one or many firewalls ──────────────────────────────────────────────
// The types mirror backend/app/services/plugin_job_service.py (job_view, item_view, preview_spec); the helpers are pure.

export type PluginJobKind = "plugin_install" | "plugin_remove" | "plugin_lock" | "plugin_unlock";
export type PluginJobAction = "install" | "remove" | "lock" | "unlock";
/** "cancelling": a stop was asked for and a step under way is being watched to its end. */
export type PluginJobStatus = "draft" | "running" | "paused" | "awaiting_confirm" | "done" | "cancelling" | "cancelled";
/** Why a job ended without finishing: a person stopped it, a person took it back, or nobody confirmed in time. */
export type FleetJobEndReason = "cancelled" | "reverted" | "expired";
export type PluginJobItemStatus =
  | "queued" | "waiting" | "running" | "verifying" | "pending_confirm" | "done" | "unchanged" | "skipped" | "confirmed"
  | "failed" | "not_started" | "unclear" | "blocked" | "revert_failed";

export interface PluginJobRisk { code: string; params: Record<string, string> }
export interface PluginJobItem {
  id: string; host_id: string | null; host_name: string; wave: number; position: number; action: PluginJobAction; status: PluginJobItemStatus; phase: string | null;
  started_at: string | null; finished_at: string | null;
  /** the result code of the step (ok, reboot_required, unchanged, core_outdated, not_started, …): the text is plugins.result.<code> */
  code: string | null; params: Record<string, string>; log_excerpt: string[]; attempts: number;
  before: { installed?: boolean; locked?: boolean; version?: string }; after: { installed?: boolean; locked?: boolean; version?: string };
  host_operation_id: string | null;
}
export interface PluginJob {
  id: string; kind: PluginJobKind; action: PluginJobAction; plugin: string; undo_of: string | null; status: PluginJobStatus; end_reason?: FleetJobEndReason | null;
  pause_reason: string | null; pause_detail: Record<string, unknown> | null; current_wave: number; wave_count: number;
  options: { canary_host_id?: string | null; wave_size?: number | null; pause_after_wave?: boolean };
  acknowledged_risks: string[]; created_by: string; created_at: string; started_by: string | null; started_at: string | null; finished_at: string | null;
  counts: Record<string, number>; items: PluginJobItem[];
}
export interface PluginJobPreviewRow {
  host_id: string; host_name: string; cluster_name: string | null; role: string | null; wave: number; position: number; action: PluginJobAction;
  /** true / false once the firewall was read, null when it could not be */
  change: boolean | null; online: string; read_status: string; installed: boolean | null; locked: boolean | null;
  version_before: string | null; version_new: string | null; flatsize: string | null; tier: string | null; comment: string | null;
  product_version: string | null; firmware_status: string | null; running: string | null;
}
export interface PluginJobPreview {
  token: string; kind: PluginJobKind; plugin: string; action: PluginJobAction; rows: PluginJobPreviewRow[]; waves: string[][];
  blocks: PluginJobRisk[]; risks: PluginJobRisk[]; warnings: PluginJobRisk[]; can_execute: boolean; requires_acknowledgement: boolean; acknowledge: string[];
}
export interface PluginJobSpec { kind: PluginJobKind; plugin: string; host_ids: string[]; options?: { canary_host_id?: string | null; wave_size?: number | null; pause_after_wave?: boolean } }
export interface PluginJobStartBody { preview_token: string; acknowledged_risks: string[]; comment?: string }
export interface PluginCatalogueEntry {
  name: string; comment: string; tier: string; flatsize: string;
  /** per firewall that offers it: the version it would get (or has) and whether it is installed there */
  hosts: Record<string, { version: string; installed: boolean }>;
}
export interface PluginCatalogue { hosts: { host_id: string; host_name: string; status: ReadStatus }[]; plugins: PluginCatalogueEntry[] }

export const JOB_KIND_OF_ACTION: Record<PluginJobAction, PluginJobKind> = {
  install: "plugin_install", remove: "plugin_remove", lock: "plugin_lock", unlock: "plugin_unlock",
};

/** A job the runner still carries (or waits for a person on): its page keeps asking. */
export function isLiveJob(job: Pick<PluginJob, "status">): boolean {
  return job.status === "running" || job.status === "awaiting_confirm" || job.status === "cancelling";
}

/** A job that is not over: a draft, running, waiting for a confirmation, stopped on a decision or being stopped. */
export function isOpenJob(job: Pick<PluginJob, "status">): boolean {
  return job.status !== "done" && job.status !== "cancelled";
}

const FINISHED_OK: PluginJobItemStatus[] = ["done", "unchanged", "skipped", "confirmed"];
const NEEDS_A_PERSON: PluginJobItemStatus[] = ["failed", "not_started", "unclear", "blocked", "revert_failed"];

export function itemFinishedOk(item: Pick<PluginJobItem, "status">): boolean {
  return FINISHED_OK.includes(item.status);
}
export function itemNeedsAPerson(item: Pick<PluginJobItem, "status">): boolean {
  return NEEDS_A_PERSON.includes(item.status);
}

/** How far a job is: the firewalls that are done (done, unchanged, confirmed) of all, and how many were skipped. */
export function jobProgress(job: Pick<PluginJob, "items">): { finished: number; skipped: number; total: number } {
  // a firewall that was skipped is not "done": "2 of 2 done" for a stopped job with one skipped firewall said more than happened
  return { finished: job.items.filter((i) => itemFinishedOk(i) && i.status !== "skipped").length, skipped: job.items.filter((i) => i.status === "skipped").length, total: job.items.length };
}

/** The items of a job grouped by wave, in the order they are carried out. */
export function itemsByWave(job: Pick<PluginJob, "items">): { wave: number; items: PluginJobItem[] }[] {
  const waves = new Map<number, PluginJobItem[]>();
  for (const item of [...job.items].sort((a, b) => a.wave - b.wave || a.position - b.position)) waves.set(item.wave, [...(waves.get(item.wave) ?? []), item]);
  return [...waves.entries()].map(([wave, items]) => ({ wave, items }));
}

/** The kind of a job that takes this one back ("install" becomes "remove", "lock" becomes "unlock" and the other way round). */
export function inverseAction(action: PluginJobAction): PluginJobAction {
  return action === "install" ? "remove" : action === "remove" ? "install" : action === "lock" ? "unlock" : "lock";
}

/** A job that has something to take back: it is over (or stands still) and at least one firewall was changed. */
export function canUndo(job: Pick<PluginJob, "status" | "items">): boolean {
  return (job.status === "done" || job.status === "paused" || job.status === "cancelled") && job.items.some((i) => i.status === "done");
}

/** The job that already takes this one back (a draft, waiting for its approval, running or done), or null: a second "Undo" would only make another copy of it. */
export function undoJobOf(job: Pick<PluginJob, "id">, jobs: readonly Pick<PluginJob, "id" | "undo_of" | "status">[]): Pick<PluginJob, "id" | "undo_of" | "status"> | null {
  return jobs.find((j) => j.undo_of === job.id && j.status !== "cancelled") ?? null;
}

/** Which sub-page of the plugin page a link names (`?tab=jobs`): unknown names fall back to the matrix. The former tab "ids" is gone (1.47): the page sends such a link to /ids. */
export function pluginTabFromQuery(value: string | null): "plugins" | "jobs" {
  return value === "jobs" ? value : "plugins";
}

/**
 * A-14: the firewalls that lack a plugin and the reason the matrix names. A plugin that is missing on one node of a pair ("pair_missing") or whose
 * configuration is there without the package ("configured_missing"); a cell that is merely empty is no reason to install anything.
 */
export function missingTargets(fleet: PluginFleet, row: PluginRow): PluginHost[] {
  const pairMissing = new Set(fleet.findings.filter((f) => f.kind === "missing" && f.plugin === row.name).flatMap((f) => f.hosts.filter((h) => h.state !== "installed").map((h) => h.host_id)));
  return fleet.hosts.filter((h) => h.status === "ok" && (pairMissing.has(h.host_id) || row.cells[h.host_id]?.state === "configured_missing"));
}

/** The plugins a reference firewall has that the others lack: the rows of the matrix, and per row the firewalls (readable ones) without the plugin. */
export function missingComparedTo(fleet: PluginFleet, referenceHostId: string): { row: PluginRow; hosts: PluginHost[] }[] {
  return fleet.plugins
    .filter((row) => row.cells[referenceHostId]?.state === "installed")
    .map((row) => ({ row, hosts: fleet.hosts.filter((h) => h.host_id !== referenceHostId && h.status === "ok" && row.cells[h.host_id]?.state !== "installed") }))
    .filter((entry) => entry.hosts.length > 0);
}

/** The partner of a firewall in its HA pair (the other readable node of the same cluster), if any. */
export function partnerOf(fleetHosts: { host_id: string; cluster_name: string | null }[], hostId: string): string | null {
  const host = fleetHosts.find((h) => h.host_id === hostId);
  if (!host?.cluster_name) return null;
  return fleetHosts.find((h) => h.host_id !== hostId && h.cluster_name === host.cluster_name)?.host_id ?? null;
}

/** Add the partners of the chosen firewalls (one pair is one unit), without doubles, in the order chosen. */
export function withPartners(fleetHosts: { host_id: string; cluster_name: string | null }[], hostIds: string[]): string[] {
  const out = [...hostIds];
  for (const id of hostIds) {
    const partner = partnerOf(fleetHosts, id);
    if (partner && !out.includes(partner)) out.push(partner);
  }
  return out;
}
