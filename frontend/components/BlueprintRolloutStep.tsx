"use client";

import { Ban, CheckCircle2, ShieldCheck } from "lucide-react";
import Link from "next/link";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ItemStatusBadge, useReasonText } from "@/components/BlueprintBits";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { useConfirm } from "@/components/ui/Confirm";
import { Modal } from "@/components/ui/Modal";
import { api } from "@/lib/api";
import { announceMark, BlueprintRun, formatCountdown, itemsByStage, mainAction, progressOf, RunItem, secondsLeft, STAGES } from "@/lib/blueprints";
import { withManagementAck } from "@/lib/managementAck";
import { useCan } from "@/lib/usePermissions";
import { useRequestSeq } from "@/lib/useRequestSeq";

const POLL_MS = 5000;

/**
 * Steps 5 and 6: the roll-out in stages. The server does the work in short calls (at most five objects each); this page keeps calling "advance"
 * until a section is complete, then waits for the person to confirm (with the countdown of the window and a fresh look at whether OPNexus still
 * reaches the firewall), then goes on. One main button per state: roll out / confirm / verify. Cancel is an outline button with a choice.
 */
export function BlueprintRolloutStep({ run, windowSeconds, onRun }: { run: BlueprintRun; windowSeconds: number | undefined; onRun: (run: BlueprintRun) => void }) {
  const { t, errorMessage } = useLanguage();
  const confirmAction = useConfirm();
  const reasonText = useReasonText();
  const mayDeploy = useCan("policy.deploy");
  const mayWrite = useCan("policy.write");
  const [busy, setBusy] = useState<"advance" | "confirm" | "verify" | "abort" | null>(null);
  const [error, setError] = useState("");
  const [paused, setPaused] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const [announcement, setAnnouncement] = useState("");
  const [asking, setAsking] = useState(false);
  const [mode, setMode] = useState<"keep" | "remove">("keep");
  const busyRef = useRef(false);
  const beginRead = useRequestSeq();      // a slow poll that was asked before an action must not overwrite that action's answer (RV15a M8)
  const lastLeft = useRef<number | null>(null);

  const action = mainAction(run.status);
  const left = run.status === "awaiting_confirm" ? secondsLeft(run, windowSeconds, now) : null;
  const progress = progressOf(run.items);
  const byStage = useMemo(() => itemsByStage(run.items), [run.items]);

  const call = useCallback(async (kind: "advance" | "confirm" | "verify", fn: () => Promise<BlueprintRun>) => {
    if (busyRef.current) return;
    busyRef.current = true;
    beginRead();     // every poll that is still on its way is out of date now
    setBusy(kind);
    setError("");
    try {
      onRun(await fn());
      setPaused(false);
    } catch (e) {
      setPaused(true);   // do not hammer a call that fails: the person decides ("Continue")
      setError(errorMessage(e, "blueprints.rollout.callFailed"));
    } finally {
      busyRef.current = false;
      setBusy(null);
    }
  }, [errorMessage, onRun, beginRead]);

  // While the run is "running" and nothing stopped it, ask for the next few objects.
  useEffect(() => {
    if (run.status !== "running" || paused || run.detail || !mayDeploy) return;
    // A short pause between two calls: the page never hammers the server, even if an answer should repeat itself.
    const id = setTimeout(() => { if (!busyRef.current) void call("advance", () => api.advanceBlueprintRun(run.id)); }, 150);
    return () => clearTimeout(id);
  }, [run, paused, mayDeploy, call]);

  // The countdown ticks every second while a window is open; the run is read again every few seconds (the sweeper may have taken objects back).
  useEffect(() => {
    if (run.status !== "awaiting_confirm") return;
    const tick = setInterval(() => setNow(Date.now()), 1000);
    const poll = setInterval(() => {
      if (busyRef.current) return;      // an action of this page is running: its answer is the news
      const current = beginRead();
      api.getBlueprintRun(run.id).then((fresh) => { if (current() && !busyRef.current) onRun(fresh); }).catch(() => {});
    }, POLL_MS);
    return () => { clearInterval(tick); clearInterval(poll); };
  }, [run.status, run.id, onRun, beginRead]);

  // Spoken: only when the window crosses 60 and 30 seconds, and once when a section or the whole run changes state; never every second.
  useEffect(() => {
    const mark = announceMark(lastLeft.current, left);
    lastLeft.current = left;
    if (mark !== null) setAnnouncement(t("blueprints.rollout.announceSeconds", { seconds: mark }));
  }, [left, t]);
  useEffect(() => {
    setAnnouncement(t("blueprints.rollout.announceState", { state: t(`blueprints.status.${run.status}`), done: progress.done, total: progress.total, stage: t(`blueprints.stage.${run.stage}`) }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [run.status, run.chunk, run.stage]);

  async function abort() {
    if (mode === "remove" && !(await confirmAction(t("blueprints.abort.confirmRemove", { host: run.host_name }), { danger: true, confirmLabel: t("blueprints.abort.removeAll") }))) return;
    setAsking(false);
    setBusy("abort");
    setError("");
    try {
      // Taking a rule off can cut the way into the firewall (R12): the server says so, the person decides, and "yes" repeats the call with the acknowledgement.
      const out = await withManagementAck(
        (acknowledge) => (acknowledge ? api.abortBlueprintRun(run.id, mode, true) : api.abortBlueprintRun(run.id, mode)),
        (hosts) => confirmAction(t("blueprints.abort.confirmRisk", { hosts }), { danger: true, confirmLabel: t("blueprints.abort.removeAll") }),
      );
      if (!out.declined) onRun(out.value);
    } catch (e) {
      setError(errorMessage(e, "blueprints.abort.failed"));
    } finally {
      setBusy(null);
    }
  }

  const open = run.status === "running" || run.status === "awaiting_confirm" || run.status === "verifying" || run.status === "ready";
  const percent = progress.total ? Math.round((progress.done / progress.total) * 100) : 0;

  return (
    <div className="space-y-5">
      <div aria-live="polite" role="status" className="sr-only">{announcement}</div>

      <div className="flex flex-wrap items-center gap-3">
        <Badge tone={run.status === "failed" ? "danger" : run.status === "cancelled" ? "neutral" : run.status === "succeeded" ? "success" : "info"}>{t(`blueprints.status.${run.status}`)}</Badge>
        <span className="text-sm text-slate-600">{t("blueprints.rollout.stageNow", { stage: t(`blueprints.stage.${run.stage}`) })}</span>
      </div>

      <div>
        <div className="flex items-center justify-between text-sm text-slate-700">
          <span>{t("blueprints.rollout.progress", { done: progress.done, total: progress.total })}</span>
          <span className="tabular-nums">{percent} %</span>
        </div>
        <div role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={percent} aria-label={t("blueprints.rollout.progressLabel")} className="mt-1 h-2 overflow-hidden rounded-full bg-slate-100">
          <div className="h-full bg-brand-500 transition-all" style={{ width: `${percent}%` }} />
        </div>
      </div>

      {run.detail && (
        <p role="alert" className="rounded-lg border border-[rgb(var(--tone-warning-border))] bg-[rgb(var(--tone-warning-bg))] p-3 text-sm text-[rgb(var(--tone-warning-text))]">
          {errorMessage({ code: run.detail.code, params: run.detail.params })}
        </p>
      )}
      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}

      {run.status === "awaiting_confirm" && (
        <Card className="space-y-2 border-[rgb(var(--tone-warning-border))] p-4">
          <h3 className="text-base font-semibold text-slate-900">{t("blueprints.rollout.confirmTitle")}</h3>
          <p className="text-sm text-slate-700">{t("blueprints.rollout.confirmText")}</p>
          {left !== null && (
            <p role="timer" aria-live="off" className={`text-2xl font-semibold tabular-nums ${left <= 30 ? "text-red-700" : "text-slate-900"}`}>
              <span className="sr-only">{t("blueprints.rollout.countdownLabel")}: </span>{formatCountdown(left)}
            </p>
          )}
          {left === 0 && <p className="text-sm text-red-700">{t("blueprints.rollout.windowOver")}</p>}
          <p className="flex items-center gap-2 text-sm">
            {run.firewall_reachable === true && <><CheckCircle2 size={16} className="text-emerald-600" aria-hidden="true" />{t("blueprints.rollout.reachableYes")}</>}
            {run.firewall_reachable === false && <><Ban size={16} className="text-red-600" aria-hidden="true" />{t("blueprints.rollout.reachableNo")}</>}
            {(run.firewall_reachable === null || run.firewall_reachable === undefined) && <span className="text-slate-500">{t("blueprints.rollout.reachableUnknown")}</span>}
          </p>
        </Card>
      )}

      <div className="space-y-3">
        {STAGES.map((stage) => {
          const items = byStage.get(stage);
          if (!items?.length) return null;
          const done = items.filter((i) => i.status === "confirmed" || i.status === "linked" || i.status === "skipped").length;
          return (
            <section key={stage} aria-labelledby={`bp-stage-${stage}`} className="rounded-xl border border-slate-200">
              <h3 id={`bp-stage-${stage}`} className="flex items-center justify-between gap-2 border-b border-slate-100 px-4 py-2 text-sm font-semibold text-slate-900">
                <span>{t(`blueprints.stage.${stage}`)}</span>
                <span className="text-xs font-normal text-slate-500">{done}/{items.length}</span>
              </h3>
              <ul className="divide-y divide-slate-100">
                {items.map((i: RunItem) => (
                  <li key={i.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2 text-sm">
                    <span className="min-w-0 break-words font-medium text-slate-800">{i.object_label}</span>
                    <span className="text-xs text-slate-500">{t(`blueprints.kinds.${i.kind}`)}</span>
                    <span className="ml-auto"><ItemStatusBadge status={i.status} /></span>
                    {i.reason && <span className="basis-full break-words text-xs text-slate-600">{reasonText(i.reason)}</span>}
                  </li>
                ))}
              </ul>
            </section>
          );
        })}
      </div>

      <div className="flex flex-wrap items-center gap-3 border-t border-slate-100 pt-4">
        {action === "advance" && (
          <Button type="button" loading={busy === "advance"} disabled={!mayDeploy} onClick={() => { setPaused(false); void call("advance", () => api.advanceBlueprintRun(run.id)); }}>
            {t(busy === "advance" ? "blueprints.rollout.running" : run.detail || paused ? "blueprints.rollout.continue" : "blueprints.rollout.running")}
          </Button>
        )}
        {action === "confirm" && (
          <Button type="button" loading={busy === "confirm"} disabled={!mayWrite || left === 0} onClick={() => void call("confirm", () => api.confirmBlueprintRun(run.id))}>
            <ShieldCheck size={16} aria-hidden="true" />{t("blueprints.rollout.confirm")}
          </Button>
        )}
        {action === "verify" && (
          <Button type="button" loading={busy === "verify"} disabled={!mayDeploy} onClick={() => void call("verify", () => api.verifyBlueprintRun(run.id))}>{t("blueprints.rollout.verify")}</Button>
        )}
        {open && (
          <Button type="button" variant="outline" loading={busy === "abort"} disabled={!mayDeploy} onClick={() => { setMode("keep"); setAsking(true); }}>{t("blueprints.abort.button")}</Button>
        )}
        {(run.status === "cancelled" || run.status === "failed") && (
          <>
            <Button href="/blueprints/run/new">{t("blueprints.rollout.startOver")}</Button>
            {run.host_id && <Link href={`/hosts/${run.host_id}`} className="text-sm font-medium text-brand-700 underline">{t("blueprints.done.openHost")}</Link>}
          </>
        )}
      </div>

      {asking && (
        <Modal title={t("blueprints.abort.title")} onClose={() => setAsking(false)}>
          <div className="space-y-4">
            <p className="text-sm text-slate-700">{t("blueprints.abort.intro")}</p>
            <fieldset className="space-y-2">
              <legend className="sr-only">{t("blueprints.abort.legend")}</legend>
              {(["keep", "remove"] as const).map((value) => (
                <label key={value} className={`flex cursor-pointer items-start gap-3 rounded-xl border p-3 text-sm ${mode === value ? "border-brand-500 bg-brand-50" : "border-slate-200"}`}>
                  <input type="radio" name="abort-mode" className="mt-1" checked={mode === value} onChange={() => setMode(value)} />
                  <span><span className="block font-medium text-slate-900">{t(`blueprints.abort.${value}`)}</span><span className="block text-slate-600">{t(`blueprints.abort.${value}Help`)}</span></span>
                </label>
              ))}
            </fieldset>
            <p className="text-xs text-slate-500">{t("blueprints.abort.partial")}</p>
            <div className="flex flex-wrap justify-end gap-2">
              <Button type="button" variant="ghost" onClick={() => setAsking(false)}>{t("blueprints.abort.back")}</Button>
              <Button type="button" variant="danger" onClick={() => void abort()}>{t("blueprints.abort.confirmButton")}</Button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
}
