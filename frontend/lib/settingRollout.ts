// The settings roll-out (1.47, A-13): types of the API and the pure helpers the matrix, the dialog and the progress panel use. The server decides everything
// (what each firewall gets, what blocks, when a wave is taken back); this module only names things and does the small sums a screen needs.
import type { FleetRow } from "@/lib/fleetSettings";

export type SettingKind = "tunable" | "syslog_destination";
export type SettingMode = "apply" | "remove" | "undo";
export type RolloutAction = "add" | "set" | "del" | "none";
/** "cancelling": a stop was asked for and a step under way is being watched to its end. */
export type RolloutStatus = "draft" | "running" | "awaiting_confirm" | "paused" | "done" | "failed" | "cancelling" | "cancelled";
export type RolloutItemStatus =
  | "queued" | "waiting" | "running" | "verifying" | "done" | "unchanged" | "failed" | "not_started" | "unclear" | "blocked" | "skipped" | "pending_confirm"
  | "confirmed" | "reverted" | "revert_failed";

export interface RolloutRisk { code: string; params: Record<string, string | number>; host?: string }

export interface RolloutSpec {
  kind: SettingKind;
  key: string;
  mode: "apply" | "remove";
  desired?: Record<string, string>;
  reference_host_id?: string | null;
  host_ids: string[];
  options?: { canary_host_id?: string | null; wave_size?: number | null; confirm_minutes?: number | null };
}

export interface RolloutPreviewRow {
  host_id: string; host_name: string; cluster_name: string | null; wave: number; position: number; action: RolloutAction; change: boolean; uuid: string | null;
  status: string; type: "w" | "t" | null; default: string | null; sync_role: "source" | "receiver" | "none" | "unknown"; sync_source: string | null;
  before: Record<string, string> | null; send: Record<string, string>; reboot_needed: boolean; changed_since_preview: boolean; blocks: string[];
}

export interface RolloutPreview {
  token: string; kind: SettingKind; key: string; mode: SettingMode; desired: Record<string, string>; rows: RolloutPreviewRow[]; waves: string[][];
  options: { canary_host_id: string | null; wave_size: number | null; confirm_minutes: number };
  blocks: RolloutRisk[]; risks: RolloutRisk[]; warnings: RolloutRisk[]; can_execute: boolean; requires_acknowledgement: boolean; acknowledge: string[];
  boot_tunable: boolean; source: { type: string; host_name?: string } | null; skipped_unchanged?: string[];
}

export interface RolloutItem {
  id: string; host_id: string | null; host_name: string; wave: number; position: number; action: RolloutAction; status: RolloutItemStatus; phase: string | null;
  started_at: string | null; finished_at: string | null; code: string | null; params: Record<string, string | number>; attempts: number; revert_deadline: string | null;
  before: Record<string, string>; send: Record<string, string>; type: "w" | "t" | null; health: string | null; reboot_needed: boolean;
  /** what the firewall held when the draft was made (a draft has no "before" yet) */
  expected?: Record<string, string>;
}

export interface Rollout {
  id: string; kind: SettingKind; key: string; mode: SettingMode; desired: Record<string, string>; source: { type?: string; host_name?: string };
  undo_of: string | null; undo_pending?: boolean; skipped_unchanged: string[]; skipped_changed: string[]; status: RolloutStatus; end_reason?: "cancelled" | "reverted" | "expired" | null; pause_reason: string | null;
  pause_detail: Record<string, unknown> | null; current_wave: number; wave_count: number; options: { confirm_minutes?: number };
  created_by: string; created_at: string; started_by: string | null; started_at: string | null; finished_at: string | null;
  confirm_deadline: string | null; counts: Record<string, number>; items: RolloutItem[]; boot_tunable: boolean;
  /** a protected setting (kern.ipc.tls.enable): OPNexus only writes it as 0 and never removes it, so there is no way back */
  undo_protected?: boolean;
}

export interface RolloutStartBody { preview_token: string; acknowledged_risks: string[]; comment?: string }

export interface RolloutCell {
  host_id: string; host_name: string; cluster_name: string | null; status: string; present: boolean; ambiguous: number; fields: Record<string, string>;
  default: string | null; type: "w" | "t" | null; sync_role: string; sync_source: string | null;
}

/** The kinds a matrix row can be rolled out for; a row of any other kind is display only. */
export function settingKindOfRow(row: Pick<FleetRow, "kind">): SettingKind | null {
  if (row.kind === "tunable") return "tunable";
  if (row.kind === "syslog") return "syslog_destination";
  return null;
}

/** The key of a log target from the name its matrix row shows ("udp4 192.0.2.10:514", "tls6 [2001:db8::10]:6514") in the form the server uses: transport|host|port. */
export function syslogKeyOfName(name: string): string | null {
  const space = name.indexOf(" ");
  if (space <= 0) return null;
  const transport = name.slice(0, space).trim().toLowerCase();
  const rest = name.slice(space + 1).trim();
  const bracket = rest.match(/^\[(.+)\]:(\d*)$/);
  if (bracket) return `${transport}|${bracket[1].toLowerCase()}|${bracket[2] || "514"}`;
  const colon = rest.lastIndexOf(":");
  if (colon <= 0) return null;
  return `${transport}|${rest.slice(0, colon).toLowerCase()}|${rest.slice(colon + 1) || "514"}`;
}

/** The key the server knows a matrix row by, or null when the row cannot be rolled out. */
export function rolloutKeyOfRow(row: Pick<FleetRow, "kind" | "name">): string | null {
  if (!row.name) return null;
  if (row.kind === "tunable") return row.name;
  if (row.kind === "syslog") return syslogKeyOfName(row.name);
  return null;
}

/** Why a row is display only (a code the page writes out), or null for a row that can be rolled out. */
export type ReadOnlyReason = "guarded_change" | "management_path" | "cron" | "accounts" | "categories" | "logging_general" | "other";
export function readOnlyReason(row: Pick<FleetRow, "kind" | "note" | "key" | "area">): ReadOnlyReason | null {
  if (row.kind === "tunable" || row.kind === "syslog") return null;
  if (row.note === "guarded_change") return "guarded_change";
  if (row.note === "management_path") return "management_path";
  if (row.kind === "cron") return "cron";
  if (row.kind === "user" || row.kind === "group") return "accounts";
  if (row.kind === "category") return "categories";
  if (row.area === "logging") return "logging_general";
  return "other";
}

/** The values a matrix row's cells hold, for the "reference" choice of the dialog: the firewalls that have the entry. */
export function hostsWithEntry(row: Pick<FleetRow, "cells">): string[] {
  return Object.entries(row.cells).filter(([, value]) => value !== null && value !== undefined).map(([id]) => id);
}

/** A firewall is offered as the source of "copy from" only while its newest backup is not older than this: the matrix reads the backup, the check reads the firewall (RV7 B5). */
export const COPY_SOURCE_MAX_AGE_HOURS = 36;

/** Is the newest backup recent enough to copy from? Unknown age (no backup data given) counts as recent: the server's check is the safety net. */
export function backupIsRecent(backup: { at: string | null } | undefined, now: number = Date.now()): boolean {
  if (!backup?.at) return true;
  const at = Date.parse(backup.at);
  return Number.isNaN(at) || now - at <= COPY_SOURCE_MAX_AGE_HOURS * 3600 * 1000;
}

export function isLiveRollout(job: Pick<Rollout, "status">): boolean {
  return job.status === "running" || job.status === "awaiting_confirm" || job.status === "cancelling";
}

export function itemsByWave(job: Pick<Rollout, "items">): { wave: number; items: RolloutItem[] }[] {
  const waves = new Map<number, RolloutItem[]>();
  for (const item of job.items) waves.set(item.wave, [...(waves.get(item.wave) ?? []), item]);
  return [...waves.entries()].sort((a, b) => a[0] - b[0]).map(([wave, items]) => ({ wave, items }));
}

const FINISHED = ["done", "unchanged", "skipped", "confirmed", "reverted"];
export function rolloutProgress(job: Pick<Rollout, "items">): { finished: number; skipped: number; total: number } {
  // a skipped firewall is finished, but not "done": the card says how many were skipped
  return { finished: job.items.filter((i) => FINISHED.includes(i.status) && i.status !== "skipped").length, skipped: job.items.filter((i) => i.status === "skipped").length, total: job.items.length };
}

/** Whole minutes (rounded up) until the deadline, never below 0; null without a deadline. */
export function minutesLeft(deadline: string | null, now: number): number | null {
  if (!deadline) return null;
  const left = Date.parse(deadline) - now;
  return Number.isNaN(left) ? null : Math.max(0, Math.ceil(left / 60000));
}

/** A finished roll-out that wrote something can be taken back with a new draft (not a protected setting: the server refuses a draft that could never start). */
export function canUndoRollout(job: Pick<Rollout, "status" | "items" | "mode"> & { undo_protected?: boolean; undo_pending?: boolean }): boolean {
  return !job.undo_protected && !job.undo_pending && undoWould(job);
}

/** The take-back would be offered if the setting were not protected (the card then says why it is not). */
export function undoWould(job: Pick<Rollout, "status" | "items">): boolean {
  return ["done", "cancelled", "paused", "failed"].includes(job.status) && job.items.some((i) => i.status === "confirmed" && i.action !== "none");
}

/** The value a firewall of a roll-out card shows as "now": what it held when the roll-out wrote (or, for a draft that has not written yet, when the draft was made). */
export function itemBefore(item: Pick<RolloutItem, "before" | "expected">): Record<string, string> {
  return Object.keys(item.before ?? {}).length > 0 ? item.before : item.expected ?? {};
}

/** Why "Start roll-out" is off, in the order a person can fix it: a block (the server will not run it), nothing to do, boxes that are not ticked. Null: it can start. */
export function startBlock(preview: Pick<RolloutPreview, "can_execute" | "blocks" | "acknowledge">, confirmed: string[]): { kind: "blocked" | "nothing" | "ticks"; block?: RolloutRisk } | null {
  if (preview.blocks.length > 0) return { kind: "blocked", block: preview.blocks[0] };
  if (!preview.can_execute) return { kind: "nothing" };
  if (!preview.acknowledge.every((code) => confirmed.includes(code))) return { kind: "ticks" };
  return null;
}

/** What the person sees for one firewall of a preview: the value now and the value after, as short texts (a removed row shows a dash). */
export function valueOf(kind: SettingKind, fields: Record<string, string> | null | undefined): string {
  if (!fields || Object.keys(fields).length === 0) return "";
  if (kind === "tunable") return fields.value ?? "";
  const target = [fields.transport, fields.hostname && `${fields.hostname}${fields.port ? `:${fields.port}` : ""}`].filter(Boolean).join(" ");
  return [target, fields.description].filter(Boolean).join(" · ");
}
