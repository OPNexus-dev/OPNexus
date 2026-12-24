"use client";

// "Roll-outs" tab of the fleet page (1.47, A-13): the settings roll-outs, newest first, with the progress of every firewall, the result of each step in words, and what a
// person may do: confirm a wave, take it back, carry on, stop, take the whole roll-out back with a new draft. A wave that waits shows how long it has left (read out
// politely once a minute). A roll-out that is running or waits is asked again every few seconds. The server decides every call: the locks only say why a control is off.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge, BadgeTone } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { useConfirm } from "@/components/ui/Confirm";
import { EmptyState } from "@/components/ui/EmptyState";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { Skeleton } from "@/components/ui/Skeleton";
import { useToast } from "@/components/ui/Toast";
import { Note } from "@/components/network/DnsBits";
import { rolloutRiskText } from "@/components/settings/SettingRolloutDialog";
import { SettingRolloutStart } from "@/components/settings/SettingRolloutStart";
import { api } from "@/lib/api";
import { Rollout, RolloutItem, RolloutItemStatus, RolloutStatus, canUndoRollout, isLiveRollout, itemBefore, itemsByWave, minutesLeft, rolloutProgress, undoWould, valueOf } from "@/lib/settingRollout";
import { Layers } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { usePollWhile } from "@/lib/usePollWhile";

const POLL_MS = 5000;
const TICK_MS = 60000;

const JOB_TONE: Record<RolloutStatus, BadgeTone> = { draft: "neutral", running: "info", awaiting_confirm: "warning", paused: "warning", done: "success", failed: "danger", cancelling: "warning", cancelled: "neutral" };
const ITEM_TONE: Record<RolloutItemStatus, BadgeTone> = {
  queued: "neutral", waiting: "neutral", running: "info", verifying: "info", pending_confirm: "warning", done: "success", unchanged: "neutral", skipped: "neutral", confirmed: "success",
  reverted: "neutral", failed: "danger", not_started: "warning", unclear: "danger", blocked: "warning", revert_failed: "danger",
};
const NEEDS_A_PERSON: RolloutItemStatus[] = ["failed", "not_started", "unclear", "blocked", "revert_failed"];

type T = (key: string, params?: Record<string, string | number>) => string;

/** Block codes whose text needs nothing but the firewall's name: the roll-out shows the text the preview showed. Any other code is shown as it is. */
const SIMPLE_BLOCKS = ["setting_host_disabled", "tunable_api_missing", "syslog_api_missing", "setting_forbidden", "setting_unreadable", "changed_since_preview"];

/** The result of one step in words: `settingRollout.result.<code>`; a block of the single path shows the text the preview showed; an unknown code is shown as it is. */
export function resultText(t: T, item: Pick<RolloutItem, "code" | "params" | "host_name">): string | null {
  if (!item.code) return null;
  const params: Record<string, string | number> = { host: item.host_name, ...item.params };
  if (typeof params.what === "string") {
    const label = t(`settingRollout.what.${params.what}`);
    if (label !== `settingRollout.what.${params.what}`) params.what = label;
  }
  const key = `settingRollout.result.${item.code}`;
  const text = t(key, params);
  if (text !== key) return text;
  if (SIMPLE_BLOCKS.includes(item.code)) return t(`network.blocks.${item.code}`, { host: item.host_name });
  return item.code;
}

function ItemRow({ item, kind }: { item: RolloutItem; kind: Rollout["kind"] }) {
  const { t } = useLanguage();
  const result = resultText(t, item);
  const reasons = typeof item.params.reasons === "string" ? item.params.reasons.split(",").map((r) => r.trim()).filter(Boolean) : [];
  return (
    <li className="py-2 text-sm" data-testid={`setting-rollout-item-${item.host_name}`}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium text-slate-900">{item.host_name}</span>
        <Badge tone={ITEM_TONE[item.status] ?? "neutral"}>{t(`settingRollout.itemStatus.${item.status}`)}</Badge>
        {item.action !== "none" && <span className="font-mono text-xs text-slate-500">{valueOf(kind, itemBefore(item)) || "–"} → {item.action === "del" ? "–" : valueOf(kind, item.send) || "–"}</span>}
        {item.reboot_needed && <Badge tone="warning">{t("settingRollout.rebootNeeded")}</Badge>}
        {item.health === "ok" && <span className="text-xs text-slate-500">{t("settingRollout.healthOk")}</span>}
      </div>
      {result && <p className="mt-0.5 text-slate-600">{result}</p>}
      {NEEDS_A_PERSON.includes(item.status) && reasons.length > 0 && (
        <ul className="mt-1 list-disc pl-5 text-slate-600">
          {reasons.map((code) => (SIMPLE_BLOCKS.includes(code) ? <li key={code}>{rolloutRiskText(t, "blocks", { code, params: {}, host: item.host_name })}</li> : <li key={code} className="font-mono text-xs">{code}</li>))}
        </ul>
      )}
    </li>
  );
}

function pauseText(t: T, job: Rollout): string | null {
  if (job.status !== "paused" || !job.pause_reason) return null;
  const detail = job.pause_detail ?? {};
  const params: Record<string, string | number> = {};
  for (const [k, v] of Object.entries(detail)) if (typeof v === "string" || typeof v === "number") params[k] = v;
  const key = `settingRollout.pause.${job.pause_reason}`;
  const text = t(key, params);
  return text === key ? job.pause_reason : text;
}

export function RolloutCard({ job, highlighted, onChanged }: { job: Rollout; highlighted: boolean; onChanged: () => void }) {
  const { t, errorMessage } = useLanguage();
  const confirmAction = useConfirm();
  const toast = useToast();
  const lacksPrepare = useMissingPermission("hosts.prepare");
  const lacksOperate = useMissingPermission("hosts.operate");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const [starting, setStarting] = useState(false);
  const lacksOperateStart = lacksOperate;
  const progress = rolloutProgress(job);
  const left = minutesLeft(job.confirm_deadline, now);
  const pause = pauseText(t, job);
  const waiting = job.status === "awaiting_confirm";
  const canRevert = waiting || (job.status === "paused" && job.items.some((i) => i.status === "pending_confirm"));      // a firewall that failed after an earlier one was written: that one still has its deadline

  useEffect(() => {
    if (!waiting) return;
    const id = setInterval(() => setNow(Date.now()), TICK_MS);
    return () => clearInterval(id);
  }, [waiting]);

  async function run(key: string, call: () => Promise<unknown>, done?: string) {
    setBusy(key);
    setError(null);
    try {
      await call();
      if (done) toast?.show(t(done), "success");
      onChanged();
    } catch (e) {
      setError(errorMessage(e, "settingRollout.actionFailed"));
    } finally {
      setBusy(null);
    }
  }

  const lockPrepare = t("settingRollout.lockPrepare");
  const prepared = (key: string, label: string, call: () => Promise<unknown>, done: string, variant: "primary" | "outline" = "outline", confirmText?: string, danger = false) => (
    <PermissionLock missing={lacksPrepare} text={lockPrepare}>
      <Button type="button" variant={variant} loading={busy === key} disabled={!!lacksPrepare || !!busy} data-testid={`setting-rollout-${key}`}
        onClick={() => void (async () => { if (confirmText && !(await confirmAction(confirmText, { danger }))) return; await run(key, call, done); })()}>{label}</Button>
    </PermissionLock>
  );

  return (
    <Card className={highlighted ? "p-4 ring-2 ring-brand-500" : "p-4"} data-testid={`setting-rollout-${job.id}`}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h3 className="flex flex-wrap items-center gap-2 text-sm font-semibold text-slate-900">
            <span className="break-all font-mono">{job.key.replaceAll("|", " ")}</span>
            <Badge tone="neutral">{t(`settingRollout.mode.${job.mode}`)}</Badge>
            <Badge tone={JOB_TONE[job.status] ?? "neutral"}>{t(`settingRollout.status.${job.status}`)}</Badge>
          </h3>
          <p className="mt-0.5 text-xs text-slate-500">
            {t(progress.skipped > 0 ? "settingRollout.progressSkipped" : "settingRollout.progress", { finished: progress.finished, total: progress.total, skipped: progress.skipped })} · {t("settingRollout.by", { name: job.started_by ?? job.created_by })}
            {job.wave_count > 1 && <> · {t("settingRollout.waveOf", { wave: job.current_wave + 1, total: job.wave_count })}</>}
          </p>
          {job.end_reason && <p className="mt-1 text-sm text-slate-600" data-testid="setting-rollout-end">{t(`fleetJob.endReason.${job.end_reason}`)}</p>}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {waiting && prepared("confirm", t("settingRollout.confirm"), () => api.confirmRollout(job.id), "settingRollout.confirmed", "primary")}
          {canRevert && prepared("revert", t("settingRollout.revert"), () => api.revertRollout(job.id), "settingRollout.reverted", "outline", t("settingRollout.revertConfirm"), true)}
          {job.status === "paused" && job.pause_reason !== "cancel_requested" && job.pause_reason !== "revert_failed" && (
            <PermissionLock missing={lacksOperate} text={t("settingRollout.lockOperate")}>
              <Button type="button" onClick={() => void run("resume", () => api.resumeRollout(job.id), "settingRollout.resumed")} loading={busy === "resume"} disabled={!!lacksOperate || !!busy}>{t("settingRollout.resume")}</Button>
            </PermissionLock>
          )}
          {(job.status === "running" || job.status === "paused" || waiting) && job.pause_reason !== "cancel_requested" &&
            prepared("cancel", t("settingRollout.cancel"), () => api.cancelRollout(job.id), "settingRollout.cancelled", "outline", t(waiting ? "settingRollout.cancelKeepsConfirm" : "settingRollout.cancelConfirm"), true)}
          {canUndoRollout(job) && prepared("undo", t("settingRollout.undo"), () => api.undoRollout(job.id), "settingRollout.undoDrafted", "outline", t("settingRollout.undoConfirm"))}
          {job.undo_pending && !job.undo_protected && undoWould(job) && <span className="text-xs text-slate-600" data-testid="setting-rollout-undo-pending">{t("settingRollout.undoPending")}</span>}
          {job.undo_protected && undoWould(job) && (
            <span className="flex flex-col items-end gap-0.5" data-testid="setting-rollout-undo-protected">
              <Button type="button" variant="outline" disabled aria-describedby={`undo-protected-${job.id}`}>{t("settingRollout.undo")}</Button>
              <span id={`undo-protected-${job.id}`} className="text-xs text-slate-600">{t("settingRollout.undoProtected")}</span>
            </span>
          )}
          {job.status === "draft" && (
            <PermissionLock missing={lacksOperateStart} text={t("settingRollout.lockOperate")}>
              <Button type="button" disabled={!!lacksOperateStart || !!busy} data-testid="setting-rollout-check-start" onClick={() => setStarting(true)}>{t("settingRollout.checkAndStart")}</Button>
            </PermissionLock>
          )}
          {job.status === "draft" && prepared("delete", t("settingRollout.delete"), () => api.deleteRollout(job.id), "settingRollout.deleted", "outline", t("settingRollout.deleteConfirm"), true)}
        </div>
      </div>
      {waiting && (
        <div className="mt-2 rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900" data-testid="setting-rollout-wait">
          <p>{t("settingRollout.waitingForYou", { wave: Number(job.pause_detail?.wave ?? job.current_wave) + 1 })}</p>
          <p aria-live="polite" data-testid="setting-rollout-countdown">{left === null ? null : left > 0 ? t("settingRollout.timeLeft", { minutes: left }) : t("settingRollout.timeUp")}</p>
          {job.boot_tunable && <p data-testid="setting-rollout-boot">{t("settingRollout.bootConfirm")}</p>}
        </div>
      )}
      {job.pause_reason === "cancel_requested" && <Note tone="warning">{t("settingRollout.pause.cancel_requested")}</Note>}
      {pause && <Note tone="warning" testId="setting-rollout-pause">{pause}</Note>}
      {job.status === "draft" && <Note>{t("settingRollout.draftNote")}</Note>}
      {job.skipped_changed.length > 0 && <Note tone="warning">{t("settingRollout.skippedChanged", { names: job.skipped_changed.join(", ") })}</Note>}
      {error && <p role="alert" className="mt-2 text-sm text-red-600">{error}</p>}
      {starting && <SettingRolloutStart job={job} onClose={() => setStarting(false)} onDone={() => { setStarting(false); onChanged(); }} />}
      <div className="mt-2 space-y-2">
        {itemsByWave(job).map(({ wave, items }) => (
          <div key={wave}>
            {job.wave_count > 1 && <p className="text-xs font-medium uppercase text-slate-500">{t("settingRollout.wave", { n: wave + 1 })}</p>}
            <ul className="divide-y divide-slate-100">{items.map((item) => <ItemRow key={item.id} item={item} kind={job.kind} />)}</ul>
          </div>
        ))}
      </div>
    </Card>
  );
}

export function SettingRolloutsPanel({ highlightJobId, reloadKey = 0 }: { highlightJobId?: string | null; reloadKey?: number }) {
  const { t } = useLanguage();
  const [jobs, setJobs] = useState<Rollout[] | null>(null);
  const [failed, setFailed] = useState(false);

  const load = useCallback(async () => {
    try {
      const out = await api.listRollouts();
      setJobs(out.jobs);
      setFailed(false);
    } catch {
      setFailed(true);
    }
  }, []);

  useEffect(() => { void load(); }, [load, reloadKey]);

  // ask again while a roll-out is running or waits for a decision (a colleague may take it): never while nothing moves. A failed read does not end it (RV15a H4): the
  // poll goes on, and also tries again when the very first read failed.
  usePollWhile(failed || !!jobs?.some(isLiveRollout), load, POLL_MS);

  if (failed && !jobs) return <Note tone="warning" testId="setting-rollouts-failed">{t("settingRollout.loadFailed")}</Note>;
  if (!jobs) return <div className="p-5"><Skeleton className="h-32 w-full" /></div>;
  if (jobs.length === 0) return <EmptyState icon={Layers} title={t("settingRollout.empty")} description={t("settingRollout.emptyDescription")} />;
  return (
    <div className="space-y-3" data-testid="setting-rollouts">
      {failed && <Note tone="warning">{t("settingRollout.loadFailed")}</Note>}
      {jobs.map((job) => <RolloutCard key={job.id} job={job} highlighted={job.id === highlightJobId} onChanged={() => void load()} />)}
    </div>
  );
}
