"use client";

// "Jobs" tab of the plugin page (1.47, B-4): the plugin jobs, newest first, with the progress of every firewall, the result of each step in words, the log excerpt of a
// step that did not end well, and the three things a person may do with a job: carry on (resume), stop (cancel), take back (undo). A job that is running is asked
// again every few seconds; nothing is asked while no job is running. The server decides every call: the locks only say why a control is off.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge, BadgeTone } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { useConfirm } from "@/components/ui/Confirm";
import { EmptyState } from "@/components/ui/EmptyState";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { SegmentedControl } from "@/components/ui/SegmentedControl";
import { Skeleton } from "@/components/ui/Skeleton";
import { useToast } from "@/components/ui/Toast";
import { Note } from "@/components/network/DnsBits";
import { pluginRiskText } from "@/components/plugins/FleetJobDialog";
import { PluginJobStart } from "@/components/plugins/PluginJobStart";
import { api } from "@/lib/api";
import { PluginJob, PluginJobItem, PluginJobItemStatus, PluginJobStatus, canUndo, isLiveJob, isOpenJob, itemNeedsAPerson, itemsByWave, jobProgress, undoJobOf } from "@/lib/plugins";
import { Puzzle } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { usePollWhile } from "@/lib/usePollWhile";

const POLL_MS = 5000;

const JOB_TONE: Record<PluginJobStatus, BadgeTone> = { draft: "neutral", running: "info", awaiting_confirm: "info", paused: "warning", done: "success", cancelling: "warning", cancelled: "neutral" };
const ITEM_TONE: Record<PluginJobItemStatus, BadgeTone> = {
  queued: "neutral", waiting: "neutral", running: "info", verifying: "info", pending_confirm: "info", done: "success", unchanged: "neutral", skipped: "neutral", confirmed: "success",
  failed: "danger", not_started: "warning", unclear: "danger", blocked: "warning", revert_failed: "danger",
};

/** The result of one step in words: `plugins.result.<code>`; a code this version does not know is shown as it is. */
export function resultText(t: (key: string, params?: Record<string, string>) => string, item: Pick<PluginJobItem, "code" | "params" | "host_name">): string | null {
  if (!item.code) return null;
  // a step that was blocked carries the code of the block (plugin_host_busy, …): its text is the one the preview showed
  if (item.code.startsWith("plugin_")) return pluginRiskText(t, "blocks", { code: item.code, params: { host: item.host_name, ...item.params } });
  const key = `plugins.result.${item.code}`;
  const text = t(key, { host: item.host_name, ...item.params });
  return text === key ? item.code : text;
}

function ItemRow({ item }: { item: PluginJobItem }) {
  const { t } = useLanguage();
  const result = resultText(t, item);
  return (
    <li className="py-2 text-sm" data-testid={`plugin-job-item-${item.host_name}`}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium text-slate-900">{item.host_name}</span>
        <Badge tone={ITEM_TONE[item.status] ?? "neutral"}>{t(`plugins.jobs.itemStatus.${item.status}`)}</Badge>
        {item.before.version && item.after.version && item.before.version !== item.after.version && (
          <span className="font-mono text-xs text-slate-500">{item.before.version} → {item.after.version}</span>
        )}
        {item.attempts > 0 && <span className="text-xs text-slate-500">{t("plugins.jobs.attempts", { count: item.attempts })}</span>}
      </div>
      {result && <p className="mt-0.5 text-slate-600">{result}</p>}
      {item.log_excerpt.length > 0 && itemNeedsAPerson(item) && (
        <details className="mt-1">
          <summary className="cursor-pointer text-xs text-slate-500">{t("plugins.jobs.log")}</summary>
          <pre className="mt-1 max-h-48 overflow-auto whitespace-pre-wrap rounded bg-slate-50 p-2 font-mono text-xs text-slate-700">{item.log_excerpt.join("\n")}</pre>
        </details>
      )}
    </li>
  );
}

function pauseText(t: (key: string, params?: Record<string, string | number>) => string, job: PluginJob): string | null {
  if (job.status !== "paused" || !job.pause_reason) return null;
  const detail = job.pause_detail ?? {};
  const params: Record<string, string | number> = {};
  for (const [k, v] of Object.entries(detail)) if (typeof v === "string" || typeof v === "number") params[k] = v;
  if (Array.isArray(detail.risks)) params.risks = detail.risks.map(String).join(", ");
  const key = `plugins.jobs.pause.${job.pause_reason}`;
  const text = t(key, params);
  return text === key ? job.pause_reason : text;
}

export function JobCard({ job, highlighted, onChanged, undoneBy = null }: { job: PluginJob; highlighted: boolean; onChanged: () => void; /** the job that already takes this one back */ undoneBy?: { status: string } | null }) {
  const { t, errorMessage } = useLanguage();
  const confirmAction = useConfirm();
  const toast = useToast();
  const lacksPlan = useMissingPermission("maintenance.plan");
  const lacksExecute = useMissingPermission("maintenance.execute");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const progress = jobProgress(job);
  const pause = pauseText(t, job);

  async function run(key: string, call: () => Promise<unknown>, done?: string) {
    setBusy(key);
    setError(null);
    try {
      await call();
      if (done) toast?.show(t(done), "success");
      onChanged();
    } catch (e) {
      setError(errorMessage(e, "plugins.jobs.actionFailed"));
    } finally {
      setBusy(null);
    }
  }

  async function cancel() {
    if (!(await confirmAction(t("plugins.jobs.cancelConfirm"), { danger: true }))) return;
    await run("cancel", () => api.cancelPluginJob(job.id), "plugins.jobs.cancelled");
  }

  async function undo() {
    if (!(await confirmAction(t("plugins.jobs.undoConfirm", { action: t(`plugins.jobs.action.${job.action}`) })))) return;
    await run("undo", () => api.undoPluginJob(job.id), "plugins.jobs.undoDrafted");
  }

  return (
    <Card className={highlighted ? "p-4 ring-2 ring-brand-500" : "p-4"} data-testid={`plugin-job-${job.id}`}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h3 className="flex flex-wrap items-center gap-2 text-sm font-semibold text-slate-900">
            <span className="font-mono">{job.plugin}</span>
            <Badge tone="neutral">{t(`plugins.jobs.action.${job.action}`)}</Badge>
            <Badge tone={JOB_TONE[job.status] ?? "neutral"}>{t(`plugins.jobs.status.${job.status}`)}</Badge>
          </h3>
          <p className="mt-0.5 text-xs text-slate-500">
            {t(progress.skipped > 0 ? "plugins.jobs.progressSkipped" : "plugins.jobs.progress", { finished: progress.finished, total: progress.total, skipped: progress.skipped })} · {t("plugins.jobs.by", { name: job.started_by ?? job.created_by })}
            {job.wave_count > 1 && <> · {t("plugins.jobs.waveOf", { wave: job.current_wave + 1, total: job.wave_count })}</>}
          </p>
          {job.end_reason && <p className="mt-1 text-sm text-slate-600" data-testid="plugin-job-end">{t(`fleetJob.endReason.${job.end_reason}`)}</p>}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {job.status === "paused" && job.pause_reason !== "cancel_requested" && (
            <PermissionLock missing={lacksExecute} text={t("plugins.jobs.lockExecute")}>
              <Button type="button" onClick={() => void run("resume", () => api.resumePluginJob(job.id), "plugins.jobs.resumed")} loading={busy === "resume"} disabled={!!lacksExecute || !!busy}>
                {t("plugins.jobs.resume")}
              </Button>
            </PermissionLock>
          )}
          {(job.status === "running" || job.status === "paused" || job.status === "awaiting_confirm") && job.pause_reason !== "cancel_requested" && (
            <PermissionLock missing={lacksPlan} text={t("plugins.jobs.lockPlan")}>
              <Button type="button" variant="outline" onClick={() => void cancel()} loading={busy === "cancel"} disabled={!!lacksPlan || !!busy}>{t("plugins.jobs.cancel")}</Button>
            </PermissionLock>
          )}
          {canUndo(job) && (
            <PermissionLock missing={lacksPlan} text={t("plugins.jobs.lockPlan")}>
              <Button type="button" variant="outline" onClick={() => void undo()} loading={busy === "undo"} disabled={!!lacksPlan || !!busy || !!undoneBy} title={undoneBy ? t("plugins.jobs.undoExists") : undefined}>{t("plugins.jobs.undo")}</Button>
            </PermissionLock>
          )}
          {job.status === "draft" && (
            <PermissionLock missing={lacksExecute} text={t("plugins.jobs.lockExecute")}>
              <Button type="button" onClick={() => setStarting(true)} disabled={!!lacksExecute || !!busy} data-testid="plugin-job-check-start">{t("plugins.jobs.checkAndStart")}</Button>
            </PermissionLock>
          )}
          {job.status === "draft" && (
            <PermissionLock missing={lacksPlan} text={t("plugins.jobs.lockPlan")}>
              <Button type="button" variant="outline" onClick={() => void run("delete", () => api.deletePluginJob(job.id))} loading={busy === "delete"} disabled={!!lacksPlan || !!busy}>{t("plugins.jobs.delete")}</Button>
            </PermissionLock>
          )}
        </div>
      </div>
      {job.pause_reason === "cancel_requested" && <Note tone="warning">{t("plugins.jobs.pause.cancel_requested")}</Note>}
      {pause && <Note tone="warning" testId="plugin-job-pause">{pause}</Note>}
      {job.status === "draft" && <Note>{t("plugins.jobs.draftNote")}</Note>}
      {undoneBy && canUndo(job) && <Note>{t("plugins.jobs.undoExists")}</Note>}
      {error && <p role="alert" className="mt-2 text-sm text-red-600">{error}</p>}
      {starting && <PluginJobStart job={job} onClose={() => setStarting(false)} onDone={() => { setStarting(false); onChanged(); }} />}
      <div className="mt-2 space-y-2">
        {itemsByWave(job).map(({ wave, items }) => (
          <div key={wave}>
            {job.wave_count > 1 && <p className="text-xs font-medium uppercase text-slate-500">{t("plugins.jobs.wave", { n: wave + 1 })}</p>}
            <ul className="divide-y divide-slate-100">{items.map((item) => <ItemRow key={item.id} item={item} />)}</ul>
          </div>
        ))}
      </div>
    </Card>
  );
}

export function JobsPanel({ highlightJobId, reloadKey = 0 }: { highlightJobId?: string | null; reloadKey?: number }) {
  const { t } = useLanguage();
  const [jobs, setJobs] = useState<PluginJob[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [view, setView] = useState<"open" | "all" | null>(null);          // null: not chosen yet, the default depends on whether a job is open

  const load = useCallback(async () => {
    try {
      const out = await api.listPluginJobs();
      setJobs(out.jobs);
      setFailed(false);
    } catch {
      setFailed(true);
    }
  }, []);

  useEffect(() => { void load(); }, [load, reloadKey]);

  // ask again while a job is running (or stands still on a decision that a colleague may take): never while nothing moves. A failed read does not end it (RV15a H4).
  usePollWhile(failed || !!jobs?.some(isLiveJob), load, POLL_MS);

  if (failed && !jobs) return <Note tone="warning" testId="plugin-jobs-failed">{t("plugins.jobs.loadFailed")}</Note>;
  if (!jobs) return <div className="p-5"><Skeleton className="h-32 w-full" /></div>;
  if (jobs.length === 0) return <EmptyState icon={Puzzle} title={t("plugins.jobs.empty")} description={t("plugins.jobs.emptyDescription")} />;

  // The old jobs of everybody pushed the open ones out of sight: with an open job the list starts with the open ones, the finished ones are one click away. The filter is
  // always there (also with no job open: then it starts on "All"), so the person finds it where it was before and sees what the other view holds.
  const open = jobs.filter(isOpenJob);
  const shown = view ?? (open.length > 0 ? "open" : "all");
  const list = shown === "open" ? jobs.filter((j) => isOpenJob(j) || j.id === highlightJobId) : jobs;
  return (
    <div className="space-y-3" data-testid="plugin-jobs">
      {failed && <Note tone="warning">{t("plugins.jobs.loadFailed")}</Note>}
      <SegmentedControl label={t("plugins.jobs.view")} value={shown} onChange={setView}
        options={[{ value: "open", label: t("plugins.jobs.viewOpen", { count: open.length }) }, { value: "all", label: t("plugins.jobs.viewAll", { count: jobs.length }) }]} />
      {list.length === 0 && <Note testId="plugin-jobs-none-open">{t("plugins.jobs.noneOpen")}</Note>}
      {list.map((job) => <JobCard key={job.id} job={job} highlighted={job.id === highlightJobId} onChanged={() => void load()} undoneBy={undoJobOf(job, jobs ?? [])} />)}
    </div>
  );
}
