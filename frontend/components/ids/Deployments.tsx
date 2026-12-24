"use client";

import { useApproval } from "@/components/ApprovalRequestDialog";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { useConfirm } from "@/components/ui/Confirm";
import { Modal } from "@/components/ui/Modal";
import { Tooltip } from "@/components/ui/Tooltip";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { useToast } from "@/components/ui/Toast";
import { api, Host, IdsDeployment, IdsProfile } from "@/lib/api";
import { deploymentActions, deploymentTone, observeProgress, observeReasonText, rolledBackText } from "@/lib/ids";
import type { IdsRulesUpdateResult } from "@/lib/idsRollout";
import Link from "next/link";
import { useEffect, useRef, useState } from "react";

/** The other firewall of an HA pair among the targets of the profile (same cluster name), or null. */
export function partnerOf(hostId: string, hosts: Pick<Host, "id" | "name" | "cluster_name">[], targetIds: string[]): { id: string; name: string } | null {
  const own = hosts.find((h) => h.id === hostId);
  if (!own?.cluster_name) return null;
  const other = hosts.find((h) => h.id !== hostId && h.cluster_name === own.cluster_name && targetIds.includes(h.id));
  return other ? { id: other.id, name: other.name } : null;
}

/** "Stop managing": the firewall keeps what it has now, or it is put back to the state OPNexus found before its first roll-out (the API's `restore`). */
function ReleaseDialog({ host, busy, onChoose, onClose }: { host: string; busy: boolean; onChoose: (restore: "keep" | "original") => void; onClose: () => void }) {
  const { t } = useLanguage();
  const [restore, setRestore] = useState<"keep" | "original">("keep");
  return (
    <Modal title={t("ids.release.title", { host })} onClose={() => { if (!busy) onClose(); }}>
      <fieldset className="space-y-3" data-testid="ids-release-dialog">
        <label className="flex items-start gap-2 text-sm text-slate-700">
          <input type="radio" name="ids-release" className="mt-1" checked={restore === "keep"} onChange={() => setRestore("keep")} />
          <span><strong>{t("ids.release.keep")}</strong><span className="block text-slate-500">{t("ids.release.keepInfo", { host })}</span></span>
        </label>
        <label className="flex items-start gap-2 text-sm text-slate-700">
          <input type="radio" name="ids-release" className="mt-1" checked={restore === "original"} onChange={() => setRestore("original")} />
          <span><strong>{t("ids.release.original")}</strong><span className="block text-slate-500">{t("ids.release.originalInfo", { host })}</span>
            {restore === "original" && <span className="mt-1 block text-slate-500" data-testid="ids-release-leftovers">{t("ids.preview.removal_leftovers")}</span>}</span>
        </label>
      </fieldset>
      <div className="mt-5 flex flex-wrap justify-end gap-2">
        <Button variant="ghost" disabled={busy} onClick={onClose}>{t("common.cancel")}</Button>
        <Button variant={restore === "original" ? "danger" : "primary"} loading={busy} onClick={() => onChoose(restore)}>{t("ids.release.confirm")}</Button>
      </div>
    </Modal>
  );
}

type RulesOutcome = { host_id: string; host_name: string; result: IdsRulesUpdateResult | null; error: string | null; hint: boolean };

/**
 * The firewalls a profile was rolled out to: state, progress of the check after the write, and the ways back. `hosts` (all firewalls) lets a firewall of an HA pair
 * load the rules on its partner; `jobs` (job id -> number of waves) names the roll-out in waves a deployment belongs to; `onShowHistory` opens the history of the profile.
 */
export function Deployments({ profile, onChanged, hosts = [], jobs = {}, onShowHistory }: {
  profile: IdsProfile; onChanged: (profile?: IdsProfile) => void; hosts?: Pick<Host, "id" | "name" | "cluster_name">[]; jobs?: Record<string, number>; onShowHistory?: () => void;
}) {
  const { t, errorMessage, ts, locale } = useLanguage();
  const confirmAction = useConfirm();
  const approval = useApproval();
  const toast = useToast();
  const lacksWrite = useMissingPermission("ids.write");
  const lacksDeploy = useMissingPermission("ids.deploy");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [rules, setRules] = useState<RulesOutcome | null>(null);
  const [releasing, setReleasing] = useState<IdsDeployment | null>(null);
  // The firewall whose Undo was confirmed: the button stays busy until the card shows the new state (the call returns before the page has the watched state), so it cannot be clicked twice.
  const [undoing, setUndoing] = useState<string | null>(null);
  const undoingStillOffered = undoing !== null && profile.deployments.some((x) => x.host_id === undoing && deploymentActions(x).canUndo);
  useEffect(() => {
    if (undoing === null) return;
    if (!undoingStillOffered) { setUndoing(null); return; }
    const timer = setTimeout(() => setUndoing(null), 20000);           // never leave the button dead if the state does not change
    return () => clearTimeout(timer);
  }, [undoing, undoingStillOffered]);

  // The result line of "Load rules now" belongs to the state the card had when it was loaded: when a card changes state (undo, stop managing, a new write) or goes away, the old line is cleared (U-T2 F6)
  const stateSignature = profile.deployments.map((x) => `${x.host_id}:${x.status}:${x.observe_state ?? ""}:${x.rolled_back_reason ?? ""}`).join("|");
  const lastSignature = useRef(stateSignature);
  useEffect(() => {
    if (lastSignature.current === stateSignature) return;
    lastSignature.current = stateSignature;
    setRules(null);
  }, [stateSignature]);

  /** "Load rules now": the rule files are downloaded on the firewall (minutes, needs internet, cannot be undone). The result is the check that follows. */
  async function loadRules(hostId: string, hostName: string) {
    if (!(await confirmAction(t("ids.rulesNow.ask", { host: hostName }), { danger: true }))) return;
    setBusy(`${hostId}:rules`); setError(null); setRules(null);
    try {
      const result = await api.idsRulesUpdate(hostId);
      setRules({ host_id: hostId, host_name: hostName, result, error: null, hint: !result.ok && result.suggest_previous_revision });
      if (result.ok && result.state !== "unverified") toast.show(t("ids.rulesNow.done", { host: hostName }), "success");
    } catch (e) {
      setRules({ host_id: hostId, host_name: hostName, result: null, error: errorMessage(e, "common.requestFailed"), hint: (e as { code?: string })?.code === "IDS_RULES_UPDATE_FAILED" });
    } finally { setBusy(null); }
  }

  async function run(d: IdsDeployment, name: string, question: string | null, call: () => Promise<IdsProfile | { pending: boolean; value?: IdsProfile }>, danger = false) {
    if (question && !(await confirmAction(question, { danger }))) return;
    setBusy(`${d.host_id}:${name}`); setError(null); setRules(null);
    if (name === "undo") setUndoing(d.host_id);
    try {
      const out = await call();
      if ("pending" in out && out.pending) { if (name === "undo") setUndoing(null); return; }
      const updated = "pending" in out ? out.value : (out as IdsProfile);
      // "stop managing" with the original state can be a roll-out of its own (IPS was on before): the row is still there, pending, and has to be watched and confirmed
      const started = name === "remove" && !!updated?.deployments.some((x) => x.host_id === d.host_id);
      toast.show(t(started ? "ids.deployments.done.restoreStarted" : `ids.deployments.done.${name}`, { host: d.host_name }), "success");
      onChanged(updated);
    } catch (e) { if (name === "undo") setUndoing(null); setError(errorMessage(e, "review.actionFailed")); onChanged(); }
    finally { setBusy(null); }
  }

  async function release(d: IdsDeployment, restore: "keep" | "original") {
    await run(d, "remove", null, async () => approval.guard(async () => api.removeIdsDeployment(profile.id, d.host_id, await token(), restore)));
    setReleasing(null);
  }

  const token = async () => (await api.previewIdsProfile(profile.id)).token;
  if (profile.deployments.length === 0) return <p className="text-sm text-slate-500">{t("ids.deployments.none")}</p>;
  return (
    <div className="space-y-3">
      {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
      {profile.deployments.map((d) => {
        const can = deploymentActions(d);
        return (
          <div key={d.host_id} className="rounded-xl border border-slate-200 p-3" data-testid={`ids-deployment-${d.host_name}`}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <strong className="text-sm">{d.host_name}</strong>
              <Badge tone={deploymentTone(d)}>{t(`ids.deployments.state.${d.status === "pending" ? (d.observe_state === "passed" ? "passed" : "watching") : d.status}`)}</Badge>
            </div>
            {(() => {
              const back = rolledBackText(t, d, locale);
              if (back) return <p className={`mt-2 break-words text-sm ${d.rolled_back_reason === "manual" || d.rolled_back_reason === "expired" ? "text-slate-600" : "text-red-700"}`} data-testid={`ids-rolled-back-${d.host_name}`}>{back}</p>;
              return d.message ? <p className="mt-2 break-words text-sm text-red-700">{ts(d.message)}</p> : null;
            })()}
            {d.job_id && (
              <p className="mt-1 text-xs text-slate-500" data-testid={`ids-wave-${d.host_name}`}>
                <Link className="text-sky-700 underline" href={`/ids/rollouts?job=${d.job_id}`}>
                  {d.wave != null && jobs[d.job_id] ? t("ids.deployments.waveOf", { n: d.wave + 1, total: jobs[d.job_id] }) : d.wave != null ? t("ids.deployments.wave", { n: d.wave + 1 }) : t("ids.deployments.inRollout")}
                </Link>
              </p>
            )}
            {can.observing && (
              <div className="mt-2" data-testid={`ids-progress-${d.host_name}`}>
                <div className="h-2 overflow-hidden rounded bg-slate-200" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={observeProgress(d)} aria-label={t("ids.deployments.progress")}>
                  <div className="h-2 bg-brand-500" style={{ width: `${observeProgress(d)}%` }} />
                </div>
                <p className="mt-1 text-xs text-slate-500">{t("ids.deployments.watching", { elapsed: d.observe_elapsed ?? 0, seconds: d.observe_seconds ?? 0 })}</p>
              </div>
            )}
            {can.undone && <p className="mt-2 text-sm text-slate-600" data-testid={`ids-undone-${d.host_name}`}>{t("ids.deployments.undone")}</p>}
            {d.observe_state === "failed" && d.observe_reason && <p className="mt-2 text-sm text-red-700">{t("ids.deployments.failedBecause", { reason: observeReasonText(t, d.observe_reason) })}</p>}
            <div className="mt-3 flex flex-wrap gap-2">
              {d.status === "pending" && (
                <PermissionLock missing={lacksWrite} text={t("ids.lock.write")}>
                  <Button disabled={!can.canConfirm || !!lacksWrite || busy !== null} loading={busy === `${d.host_id}:confirm`}
                    onClick={() => run(d, "confirm", null, () => api.confirmIdsProfile(profile.id, d.host_id))}>{t("ids.deployments.confirm")}</Button>
                </PermissionLock>
              )}
              {can.canRevertNow && (
                <PermissionLock missing={lacksWrite} text={t("ids.lock.write")}>
                  <Tooltip content={t("ids.deployments.revertTip")}>
                    <Button variant="danger" disabled={!!lacksWrite || busy !== null} loading={busy === `${d.host_id}:revert`}
                      onClick={() => run(d, "revert", t("ids.deployments.revertAsk", { host: d.host_name }), () => api.revertIdsNow(profile.id, d.host_id), true)}>{t("ids.deployments.revertNow")}</Button>
                  </Tooltip>
                </PermissionLock>
              )}
              {can.canUndo && (
                <PermissionLock missing={lacksDeploy} text={t("ids.lock.deploy")}>
                  <Tooltip content={t("ids.deployments.undoTip")}>
                    <Button variant="outline" disabled={!!lacksDeploy || busy !== null || undoing === d.host_id} loading={busy === `${d.host_id}:undo` || undoing === d.host_id}
                      onClick={() => run(d, "undo", t("ids.deployments.undoAsk", { host: d.host_name }), async () => approval.guard(async () => api.undoIdsDeployment(profile.id, d.host_id, await token())), true)}>{t("ids.deployments.undo")}</Button>
                  </Tooltip>
                </PermissionLock>
              )}
              {can.canRetryRollback && (
                <PermissionLock missing={lacksDeploy} text={t("ids.lock.deploy")}>
                  <Button variant="secondary" disabled={!!lacksDeploy || busy !== null} loading={busy === `${d.host_id}:retry`}
                    onClick={() => run(d, "retry", null, async () => api.retryIdsRollback(profile.id, d.host_id, await token()))}>{t("review.retryRollback")}</Button>
                </PermissionLock>
              )}
              {can.canRemove && (
                <PermissionLock missing={lacksDeploy} text={t("ids.lock.deploy")}>
                  <Tooltip content={t("ids.deployments.removeTip")}>
                    <Button variant="outline" disabled={!!lacksDeploy || busy !== null} loading={busy === `${d.host_id}:remove`} onClick={() => setReleasing(d)}>{t("ids.deployments.remove")}</Button>
                  </Tooltip>
                </PermissionLock>
              )}
              {d.status === "success" && (
                <>
                  <PermissionLock missing={lacksDeploy} text={t("ids.lock.deploy")}>
                    <Button variant="outline" disabled={!!lacksDeploy || busy !== null} loading={busy === `${d.host_id}:rules`} onClick={() => void loadRules(d.host_id, d.host_name)}>{t("ids.rulesNow.button")}</Button>
                  </PermissionLock>
                  {(() => {
                    const partner = partnerOf(d.host_id, hosts, profile.effective_host_ids);
                    if (!partner || profile.deployments.some((x) => x.host_id === partner.id)) return null;
                    return (
                      <PermissionLock missing={lacksDeploy} text={t("ids.lock.deploy")}>
                        <Button variant="outline" disabled={!!lacksDeploy || busy !== null} loading={busy === `${partner.id}:rules`} onClick={() => void loadRules(partner.id, partner.name)}>{t("ids.rulesNow.partnerButton", { partner: partner.name })}</Button>
                      </PermissionLock>
                    );
                  })()}
                </>
              )}
            </div>
          </div>
        );
      })}
      {releasing && <ReleaseDialog host={releasing.host_name} busy={busy === `${releasing.host_id}:remove`} onClose={() => setReleasing(null)} onChoose={(restore) => void release(releasing, restore)} />}
      {rules && (
        <div role="status" className={`rounded-lg p-3 text-sm ${rules.result?.ok ? (rules.result.state === "unverified" && !rules.result.already_current ? "bg-amber-50 text-amber-800" : "bg-emerald-50 text-emerald-800") : "bg-red-50 text-red-700"}`} data-testid="ids-rules-result">
          {rules.result?.ok && rules.result.state !== "unverified" && <p>{t("ids.rulesNow.done", { host: rules.host_name })}</p>}
          {rules.result?.ok && rules.result.state === "unverified" && rules.result.already_current && <p data-testid="ids-rules-current">{t("ids.rulesNow.alreadyCurrent", { host: rules.host_name })}</p>}
          {/* the firewall's own "same version" replaces the generic "could not tell" text, it is not printed below it (S2-E3) */}
          {rules.result?.ok && rules.result.state === "unverified" && !rules.result.already_current && <p>{t("ids.rulesNow.notDownloaded", { host: rules.host_name })}</p>}
          {rules.result && !rules.result.ok && (
            <p>{t("ids.rulesNow.failed", { host: rules.host_name, reason: rules.result.reason ? observeReasonText(t, rules.result.reason) : "" })}{rules.result.detail ? ` (${rules.result.detail})` : ""}</p>
          )}
          {rules.error && <p>{rules.error}</p>}
          {rules.hint && (
            <p className="mt-1">{t("ids.rulesNow.hint")}{onShowHistory && <> <button type="button" className="underline" onClick={onShowHistory}>{t("ids.rulesNow.openHistory")}</button></>}</p>
          )}
        </div>
      )}
    </div>
  );
}
