// IDS/IPS roll-out in waves (1.47, B-3b): the types of the API and the pure helpers the roll-out page and its dialog use. The server decides everything (the waves,
// what blocks, when a wave may go on); this module only names things and does the small sums a screen needs. No DOM, no React.
import type { BadgeTone } from "@/components/ui/Badge";
import type { IdsFinding2, IdsSchedule } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import { observeReasonText } from "@/lib/ids";

type T = (key: string, params?: Record<string, string | number>) => string;

export type IdsRolloutStatus = "draft" | "running" | "awaiting_confirm" | "paused" | "done" | "cancelling" | "cancelled" | "failed";
export type IdsRolloutEndReason = "cancelled" | "reverted" | "expired";
export type IdsPauseReason = "wave_done" | "item_failed" | "revert_failed" | "cancel_requested";
export type IdsRolloutItemStatus = "queued" | "running" | "pending_confirm" | "confirmed" | "unchanged" | "failed" | "blocked" | "unclear" | "revert_failed" | "reverted" | "skipped";

export interface IdsRolloutWave { index: number; label: string; soak_minutes: number; host_ids: string[] }

export interface IdsRolloutItem {
  id: string; host_id: string | null; host_name: string; wave: number; position: number; status: IdsRolloutItemStatus; phase: string | null;
  started_at: string | null; finished_at: string | null;
  /** the result code of the step: the text is ids.rollout.code.<code> */
  code: string | null; params: Record<string, string | number>; attempts: number; revert_deadline: string | null;
  deployment_status: string | null; observe_state: "writing" | "running" | "passed" | "failed" | null; observe_elapsed: number | null; observe_seconds: number | null; observe_reason: string | null;
  deployment_deadline: string | null;
}

export interface IdsRolloutView {
  id: string; profile_id: string; profile_name: string; mode: "ids" | "ips"; risky: boolean; status: IdsRolloutStatus; end_reason: IdsRolloutEndReason | null;
  pause_reason: IdsPauseReason | null; pause_detail: Record<string, unknown> | null; current_wave: number; waves: IdsRolloutWave[]; acknowledged_risks: string[];
  created_by: string; created_at: string; started_by: string | null; started_at: string | null; finished_at: string | null; confirm_deadline: string | null;
  counts: Record<string, number>; items: IdsRolloutItem[];
  /** while the roll-out waits between two waves: when the waiting time after the wave before is over (the next wave cannot start earlier) */
  advance_not_before?: string | null;
}

export interface IdsDownloadRow { host_id: string; host_name: string; canary: boolean; enabled: boolean; hour: number; minute: number }
export interface IdsDownloadPlan { managed: boolean; schedule: IdsSchedule; rows: IdsDownloadRow[]; bytes_per_run: number; token_set: boolean; token_property: string | null }
export interface IdsHostProperties { host_id: string; properties: { name: string; set: boolean }[] }
export interface IdsRulesUpdateResult { host_id: string; host_name: string; ok: boolean; state: "passed" | "unverified" | "failed"; reason: string | null; detail: string | null; downloaded: boolean | null; already_current?: boolean; suggest_previous_revision: boolean }

export interface IdsFindingOnHost extends IdsFinding2 { host?: string }
export interface IdsRolloutPreviewRow { host_id: string; host_name: string; cluster_name: string | null; wave: number; position: number; canary: boolean; blocks: string[]; risks: string[] }
export interface IdsRolloutPreview {
  token: string; profile: { id: string; name: string }; mode: "ids" | "ips"; risky: boolean; rows: IdsRolloutPreviewRow[]; waves: IdsRolloutWave[];
  blocks: IdsFindingOnHost[]; risks: IdsFindingOnHost[]; warnings: IdsFindingOnHost[]; can_execute: boolean; requires_acknowledgement: boolean; acknowledge: string[];
  needs_confirm_name: boolean; observe_seconds: number | null; download_plan: IdsDownloadRow[]; download_bytes: number; token_property: string | null; token_set: boolean;
}
export interface IdsRolloutStartBody { preview_token: string; acknowledged_risks: string[]; confirm_name?: string; comment?: string }

const FINISHED_ITEM: IdsRolloutItemStatus[] = ["confirmed", "unchanged", "skipped", "reverted"];

/** The roll-out moves (or may be moved by a colleague): the page asks again every few seconds, also while it is being stopped. */
export function isLiveIdsRollout(job: Pick<IdsRolloutView, "status">): boolean {
  return job.status === "running" || job.status === "awaiting_confirm" || job.status === "cancelling" || job.status === "paused";
}

/** What the person may do with the roll-out in this state; the server decides each call again. */
export function rolloutActions(job: Pick<IdsRolloutView, "status" | "pause_reason">) {
  const paused = job.status === "paused";
  return {
    canStart: job.status === "draft",
    canDelete: job.status === "draft",
    canConfirm: job.status === "awaiting_confirm",
    canAdvance: paused && job.pause_reason === "wave_done",
    canResume: paused && job.pause_reason === "item_failed",
    canAbort: job.status === "running" || job.status === "awaiting_confirm" || (paused && job.pause_reason !== "cancel_requested"),
  };
}

/** A wave is confirmed only when every firewall of it that waits has passed its check: the reason otherwise ("observing" = still watched, "failed" = a check failed). */
export function confirmState(job: Pick<IdsRolloutView, "items">): { ready: boolean; reason: "observing" | "failed" | null; waiting: number } {
  const waiting = job.items.filter((i) => i.status === "pending_confirm");
  const failed = waiting.some((i) => i.observe_state === "failed");
  const notPassed = waiting.filter((i) => i.observe_state !== "passed" && i.observe_state !== "failed").length;
  if (failed) return { ready: false, reason: "failed", waiting: notPassed };
  if (notPassed > 0) return { ready: false, reason: "observing", waiting: notPassed };
  return { ready: true, reason: null, waiting: 0 };
}

export interface IdsWaveRow extends IdsRolloutWave { items: IdsRolloutItem[]; state: "done" | "current" | "upcoming" }

/** The waves of the roll-out as a stepper: the firewalls of each (in the order they are written) and whether the wave is done, the one in progress or still to come. */
export function waveRows(job: Pick<IdsRolloutView, "waves" | "items" | "current_wave" | "status">): IdsWaveRow[] {
  return job.waves.map((wave) => {
    const items = job.items.filter((i) => i.wave === wave.index).sort((a, b) => a.position - b.position);
    const finished = items.length > 0 && items.every((i) => FINISHED_ITEM.includes(i.status));
    const started = items.some((i) => i.status !== "queued");
    const state: IdsWaveRow["state"] = finished || (!started && wave.index < job.current_wave) ? "done" : started || (wave.index === job.current_wave && job.status === "running") ? "current" : "upcoming";
    return { ...wave, items, state };
  });
}

export function observePercent(item: Pick<IdsRolloutItem, "observe_elapsed" | "observe_seconds">): number {
  if (!item.observe_seconds || item.observe_elapsed == null) return 0;
  return Math.max(0, Math.min(100, Math.round((item.observe_elapsed / item.observe_seconds) * 100)));
}

export function rolloutTone(status: IdsRolloutStatus): BadgeTone {
  return ({ draft: "neutral", running: "info", awaiting_confirm: "warning", paused: "warning", done: "success", cancelling: "warning", cancelled: "neutral", failed: "danger" } as Record<IdsRolloutStatus, BadgeTone>)[status] ?? "neutral";
}

export function itemTone(status: IdsRolloutItemStatus): BadgeTone {
  return ({ queued: "neutral", running: "info", pending_confirm: "warning", confirmed: "success", unchanged: "neutral", failed: "danger", blocked: "warning", unclear: "danger", revert_failed: "danger", reverted: "neutral", skipped: "neutral" } as Record<IdsRolloutItemStatus, BadgeTone>)[status] ?? "neutral";
}

/** The result of one step in words (`ids.rollout.code.<code>`); the reason of a roll-back and of a failed check are words as well. An unknown code is shown as it is. */
export function itemCodeText(t: T, item: Pick<IdsRolloutItem, "code" | "params" | "host_name"> & { observe_state?: string | null }): string | null {
  if (!item.code) return null;
  if (item.code === "written" && (item.observe_state === "passed" || item.observe_state === "failed")) return null;     // "being watched" is not true any more: the badge says what the check found
  const params: Record<string, string | number> = { host: item.host_name, ...item.params };
  if (item.code === "rolled_back") {
    const reason = String(item.params.reason ?? "");
    const detail = typeof item.params.detail === "string" && item.params.detail ? observeReasonText(t, item.params.detail) : "";
    const key = `ids.rollout.code.rolled_back_${reason}${reason === "observation_failed" && detail ? "_detail" : ""}`;
    const text = t(key, { host: item.host_name, detail });
    return text === key ? t("ids.rollout.code.rolled_back", { host: item.host_name, reason }) : text;
  }
  if (item.code === "write_failed" && typeof params.reason === "string") params.reason = observeReasonText(t, params.reason);
  const key = `ids.rollout.code.${item.code}`;
  const text = t(key, params);
  return text === key ? item.code : text;
}

/** Why the next wave is not ready, from the server's reason ("soak until 2026-12-20T18:25:00Z", the older "soak until 14:30 UTC", "not_confirmed", "fw1: suricata_not_running"),
 * in the page's language. An instant is written in the reader's own time zone, the way times are written elsewhere. No full stop at the end: the error text adds it. */
export function waveNotReady(t: T, reason: string, locale = "en-GB"): string {
  const instant = /^soak until (\d{4}-\d{2}-\d{2}T[\d:]+(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))$/.exec(reason);
  if (instant) return t("ids.rollout.notReady.soak", { time: formatDateTime(instant[1], locale) });
  const soak = /^soak until (\d{1,2}:\d{2}) UTC$/.exec(reason);
  if (soak) return t("ids.rollout.notReady.soak", { time: `${soak[1]} UTC` });
  if (reason === "not_confirmed") return t("ids.rollout.notReady.not_confirmed");
  const host = /^(.+?): ([a-z_]+)$/.exec(reason);
  if (host) return t("ids.rollout.notReady.host", { host: host[1], reason: observeReasonText(t, host[2]) });
  return reason;
}
