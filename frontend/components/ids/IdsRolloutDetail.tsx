"use client";

import { IdsRolloutReview } from "@/components/ids/IdsRolloutReview";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { useConfirm } from "@/components/ui/Confirm";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { useToast } from "@/components/ui/Toast";
import { api } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import { observeReasonText } from "@/lib/ids";
import {
  IdsRolloutItem, IdsRolloutView, confirmState, itemCodeText, itemTone, observePercent, rolloutActions, rolloutTone, waveNotReady, waveRows,
} from "@/lib/idsRollout";
import { minutesLeft } from "@/lib/settingRollout";
import { useEffect, useState } from "react";

const TICK_MS = 60000;
const SOAK_TICK_MS = 15000;

function ItemRow({ item }: { item: IdsRolloutItem }) {
  const { t } = useLanguage();
  const result = itemCodeText(t, item);
  const watching = item.observe_state === "running" || item.observe_state === "writing";
  return (
    <li className="py-2 text-sm" data-testid={`ids-rollout-item-${item.host_name}`}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium text-slate-900">{item.host_name}</span>
        <Badge tone={itemTone(item.status)}>{t(`ids.rollout.itemStatus.${item.status}`)}</Badge>
        {item.status === "pending_confirm" && item.observe_state === "passed" && <Badge tone="success">{t("ids.rollout.observe.passed")}</Badge>}
        {item.status === "pending_confirm" && item.observe_state === "failed" && <Badge tone="danger">{t("ids.rollout.observe.failed")}</Badge>}
      </div>
      {result && <p className="mt-0.5 text-slate-600">{result}</p>}
      {item.status === "pending_confirm" && watching && (
        <div className="mt-1" data-testid={`ids-rollout-progress-${item.host_name}`}>
          <div className="h-2 overflow-hidden rounded bg-slate-200" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={observePercent(item)} aria-label={t("ids.deployments.progress")}>
            <div className="h-2 bg-brand-500" style={{ width: `${observePercent(item)}%` }} />
          </div>
          <p className="mt-1 text-xs text-slate-500">{t("ids.deployments.watching", { elapsed: item.observe_elapsed ?? 0, seconds: item.observe_seconds ?? 0 })}</p>
        </div>
      )}
      {item.observe_state === "failed" && item.observe_reason && <p className="mt-1 text-red-700">{t("ids.deployments.failedBecause", { reason: observeReasonText(t, item.observe_reason) })}</p>}
    </li>
  );
}

/** One roll-out in waves: the stepper of the waves, every firewall with its check, and what the person may do now. The server decides every call; the locks only say why a control is off. */
export function IdsRolloutDetail({ job, onChanged, onDeleted }: { job: IdsRolloutView; onChanged: (job?: IdsRolloutView) => void; onDeleted: () => void }) {
  const { t, errorMessage, locale } = useLanguage();
  const confirmAction = useConfirm();
  const toast = useToast();
  const lacksWrite = useMissingPermission("ids.write");
  const lacksDeploy = useMissingPermission("ids.deploy");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [errorUntil, setErrorUntil] = useState<number | null>(null);      // a "not ready yet" answer is only true until the waiting time is over
  const [reviewing, setReviewing] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const can = rolloutActions(job);
  const confirm = confirmState(job);
  const rows = waveRows(job);
  const left = minutesLeft(job.confirm_deadline, now);
  const waiting = job.status === "awaiting_confirm";
  const detailWave = Number(job.pause_detail?.wave ?? job.current_wave) + 1;

  // the waiting time between two waves: the button for the next wave is off until it is over, and says when it opens
  const notBefore = job.advance_not_before ? Date.parse(job.advance_not_before) : NaN;
  const soakOpen = can.canAdvance && Number.isFinite(notBefore) && now < notBefore;
  const errorOpen = errorUntil !== null && now < errorUntil;
  const soakLeft = soakOpen ? Math.max(1, Math.ceil((notBefore - now) / 60000)) : 0;

  useEffect(() => {
    if (!waiting && !soakOpen && !errorOpen) return;
    const id = setInterval(() => setNow(Date.now()), waiting && !soakOpen && !errorOpen ? TICK_MS : SOAK_TICK_MS);
    // and once more right after the time is over: the button turns on and the red line goes without waiting for the next tick
    const ends = [soakOpen ? notBefore : null, errorOpen ? errorUntil : null].filter((x): x is number => x !== null);
    const edge = ends.length > 0 ? setTimeout(() => setNow(Date.now()), Math.max(0, Math.min(...ends) - Date.now()) + 100) : null;
    return () => { clearInterval(id); if (edge !== null) clearTimeout(edge); };
  }, [waiting, soakOpen, errorOpen, notBefore, errorUntil]);

  async function run(key: string, call: () => Promise<IdsRolloutView | void>, done?: string, question?: { text: string; danger?: boolean }) {
    if (question && !(await confirmAction(question.text, { danger: question.danger }))) return;
    setBusy(key); setError(null); setErrorUntil(null);
    try {
      const out = await call();
      if (done) toast.show(t(done), "success");
      onChanged(out ?? undefined);
    } catch (e) {
      const code = (e as { code?: string } | null)?.code;
      const reason = String((e as { params?: Record<string, string> }).params?.reason ?? "");
      setError(code === "IDS_WAVE_NOT_READY" ? t("errors.IDS_WAVE_NOT_READY", { reason: waveNotReady(t, reason, locale) }) : errorMessage(e, "common.requestFailed"));
      const until = /^soak until (\d{4}-\d{2}-\d{2}T\S+)$/.exec(reason);
      setErrorUntil(code === "IDS_WAVE_NOT_READY" && until && Number.isFinite(Date.parse(until[1])) ? Date.parse(until[1]) : null);
      setNow(Date.now());
      onChanged();
    } finally { setBusy(null); }
  }

  const pauseKey = job.status === "paused" && job.pause_reason ? `ids.rollout.pause.${job.pause_reason}` : null;
  const pauseText = pauseKey ? t(pauseKey, { wave: detailWave }) : null;
  const done = job.items.filter((i) => ["confirmed", "unchanged", "reverted"].includes(i.status)).length;
  const skipped = job.items.filter((i) => i.status === "skipped").length;
  return (
    <Card className="p-4" data-testid={`ids-rollout-${job.id}`}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h2 className="flex flex-wrap items-center gap-2 text-sm font-semibold text-slate-900">
            <span className="break-words">{job.profile_name}</span>
            <Badge tone="neutral">{t(`ids.mode.${job.mode}`)}</Badge>
            <Badge tone={rolloutTone(job.status)} data-testid="ids-rollout-status">{t(`ids.rollout.status.${job.status}`)}</Badge>
          </h2>
          <p className="mt-0.5 text-xs text-slate-500">
            {t(skipped > 0 ? "ids.rollout.progressSkipped" : "ids.rollout.progress", { finished: done, total: job.items.length, skipped })} · {t("ids.rollout.by", { name: job.started_by ?? job.created_by })}
            {job.waves.length > 1 && <> · {t("ids.rollout.waveOf", { wave: Math.min(job.current_wave, job.waves.length - 1) + 1, total: job.waves.length })}</>}
          </p>
          {job.end_reason && <p className="mt-1 text-sm text-slate-600" data-testid="ids-rollout-end">{t(`fleetJob.endReason.${job.end_reason}`)}</p>}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {can.canStart && (
            <PermissionLock missing={lacksDeploy} text={t("ids.lock.deploy")}>
              <Button disabled={!!lacksDeploy || busy !== null} onClick={() => setReviewing(true)}>{t("ids.rollout.checkAndStart")}</Button>
            </PermissionLock>
          )}
          {can.canConfirm && (
            <PermissionLock missing={lacksWrite} text={t("ids.lock.write")}>
              <Button disabled={!!lacksWrite || !confirm.ready || busy !== null} loading={busy === "confirm"} aria-describedby={!confirm.ready ? `confirm-why-${job.id}` : undefined}
                onClick={() => void run("confirm", () => api.confirmIdsRollout(job.id), "ids.rollout.confirmed")}>{t("ids.rollout.confirmWave")}</Button>
            </PermissionLock>
          )}
          {can.canAdvance && (
            <PermissionLock missing={lacksDeploy} text={t("ids.lock.deploy")}>
              <Button disabled={!!lacksDeploy || busy !== null || soakOpen} loading={busy === "advance"} aria-describedby={soakOpen ? `advance-wait-${job.id}` : undefined}
                onClick={() => void run("advance", () => api.advanceIdsRollout(job.id), "ids.rollout.advanced")}>{t("ids.rollout.advance")}</Button>
            </PermissionLock>
          )}
          {can.canResume && (
            <PermissionLock missing={lacksDeploy} text={t("ids.lock.deploy")}>
              <Button disabled={!!lacksDeploy || busy !== null} loading={busy === "resume"} onClick={() => void run("resume", () => api.resumeIdsRollout(job.id), "ids.rollout.resumed")}>{t("ids.rollout.resume")}</Button>
            </PermissionLock>
          )}
          {can.canAbort && (
            <PermissionLock missing={lacksDeploy} text={t("ids.lock.deploy")}>
              <Button variant="outline" disabled={!!lacksDeploy || busy !== null} loading={busy === "abort"}
                onClick={() => void run("abort", () => api.abortIdsRollout(job.id), "ids.rollout.aborted", { text: t("ids.rollout.abortAsk"), danger: true })}>{t("ids.rollout.abort")}</Button>
            </PermissionLock>
          )}
          {can.canDelete && (
            <PermissionLock missing={lacksWrite} text={t("ids.lock.write")}>
              <Button variant="dangerSubtle" disabled={!!lacksWrite || busy !== null} loading={busy === "delete"}
                onClick={() => void run("delete", async () => { await api.deleteIdsRollout(job.id); onDeleted(); }, "ids.rollout.deleted")}>{t("ids.rollout.deleteDraft")}</Button>
            </PermissionLock>
          )}
        </div>
      </div>
      {job.status === "draft" && <p className="mt-2 text-sm text-slate-600">{t("ids.rollout.draftNote")}</p>}
      {job.status === "cancelling" && <p className="mt-2 rounded-lg bg-flame-50 p-3 text-sm text-flame-800" role="status" data-testid="ids-rollout-cancelling">{t("ids.rollout.cancellingNote")}</p>}
      {waiting && (
        <div className="mt-2 rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900" data-testid="ids-rollout-wait">
          <p>{t("ids.rollout.waitingForYou", { wave: Number(job.current_wave) + 1 })}</p>
          <p aria-live="polite" data-testid="ids-rollout-countdown">{left === null ? null : left > 0 ? t("ids.rollout.timeLeft", { minutes: left }) : t("ids.rollout.timeUp")}</p>
          {!confirm.ready && (
            <p id={`confirm-why-${job.id}`} data-testid="ids-rollout-confirm-why">
              {confirm.reason === "failed" ? t("ids.rollout.confirmWhy.failed") : t("ids.rollout.confirmWhy.observing", { count: confirm.waiting })}
            </p>
          )}
        </div>
      )}
      {pauseText && <p className="mt-2 rounded-lg bg-flame-50 p-3 text-sm text-flame-800" data-testid="ids-rollout-pause">{pauseText}</p>}
      {soakOpen && (
        <p id={`advance-wait-${job.id}`} className="mt-2 text-sm text-slate-600" data-testid="ids-rollout-advance-wait">
          {t("ids.rollout.advanceWait", { time: formatDateTime(notBefore, locale) })} {t("ids.rollout.advanceWaitLeft", { minutes: soakLeft })}
        </p>
      )}
      {error && !(errorUntil !== null && !errorOpen) && <p role="alert" className="mt-2 text-sm text-red-700" data-testid="ids-rollout-error">{error}</p>}
      <ol className="mt-3 space-y-3" aria-label={t("ids.rollout.stepper")} data-testid="ids-rollout-waves">
        {rows.map((wave) => (
          <li key={wave.index} className="rounded-xl border border-slate-200 p-3" data-testid={`ids-rollout-wave-${wave.index}`} aria-current={wave.state === "current" ? "step" : undefined}>
            <p className="flex flex-wrap items-center gap-2 text-sm font-medium text-slate-900">
              <span>{wave.label || t("ids.rollout.waveName", { n: wave.index + 1 })}</span>
              <Badge tone={wave.state === "done" ? "success" : wave.state === "current" ? "info" : "neutral"}>{t(`ids.rollout.waveState.${wave.state}`)}</Badge>
              <span className="text-xs font-normal text-slate-500">{t("ids.rollout.soakShort", { minutes: wave.soak_minutes })}</span>
            </p>
            <ul className="mt-1 divide-y divide-slate-100">{wave.items.map((item) => <ItemRow key={item.id} item={item} />)}</ul>
          </li>
        ))}
      </ol>
      {reviewing && <IdsRolloutReview job={job} onClose={() => setReviewing(false)} onStarted={(started) => { setReviewing(false); onChanged(started ?? undefined); }} />}
    </Card>
  );
}
