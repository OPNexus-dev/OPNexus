"use client";

import { ApprovalBadge, useApproval } from "@/components/ApprovalRequestDialog";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Loading } from "@/components/ui/Loading";
import { Modal } from "@/components/ui/Modal";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { useToast } from "@/components/ui/Toast";
import { InfoTip } from "@/components/ui/Tooltip";
import { api } from "@/lib/api";
import { groupFindings, groupLabel } from "@/lib/findings";
import { downloadSummary, findingKey } from "@/lib/ids";
import type { IdsFindingOnHost, IdsRolloutPreview, IdsRolloutView } from "@/lib/idsRollout";
import { useEffect, useMemo, useRef, useState } from "react";

/**
 * "Check and start" of a roll-out in waves: the draft's own preview (what is rolled out, in which order), the blocks on top, every risk as a required tick, the plan of the
 * rule downloads, and for a switch to IPS a step of its own (type the profile name). The server checks all of it again and refuses a preview that is no longer current.
 */
export function IdsRolloutReview({ job, onClose, onStarted }: { job: IdsRolloutView; onClose: () => void; onStarted: (job: IdsRolloutView | null) => void }) {
  const { t, errorMessage, locale } = useLanguage();
  const toast = useToast();
  const approval = useApproval({ onAsk: () => setBusy(false) });
  const lacksDeploy = useMissingPermission("ids.deploy");
  const [plan, setPlan] = useState<IdsRolloutPreview | null>(null);
  const [ticked, setTicked] = useState<Set<string>>(new Set());
  const [typed, setTyped] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [reload, setReload] = useState(0);
  const fail = useRef(errorMessage);
  fail.current = errorMessage;

  useEffect(() => {
    let active = true;
    setLoading(true);
    api.idsRolloutPreview(job.id).then((p) => {
      if (!active) return;
      setPlan(p);
      setTicked((prev) => new Set([...prev].filter((code) => p.acknowledge.includes(code))));
    }).catch((e) => { if (active) setError(fail.current(e, "review.loadFailed")); }).finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [job.id, reload]);

  const text = (kind: "blocks" | "risks" | "warnings", f: IdsFindingOnHost) => t(findingKey(kind, f.code), { ...(f.params ?? {}), host: f.host ?? String(f.params?.host ?? "") } as Record<string, string | number>);
  const nameOk = !plan?.needs_confirm_name || typed.trim() === job.profile_name;
  const unticked = (plan?.acknowledge ?? []).filter((code) => !ticked.has(code));
  const ready = !!plan && plan.can_execute && unticked.length === 0 && nameOk;
  const hostIds = useMemo(() => (plan?.rows ?? []).map((r) => r.host_id), [plan]);
  const needsApproval = approval.requires(hostIds.length ? hostIds : undefined, "ids");
  const riskCodes = useMemo(() => [...new Set([...(plan?.acknowledge ?? []), ...(plan?.risks ?? []).map((r) => r.code)])], [plan]);
  const canary = plan?.rows.find((r) => r.canary)?.host_name ?? plan?.rows[0]?.host_name ?? "";
  const toggle = (code: string) => setTicked((prev) => { const next = new Set(prev); if (next.has(code)) next.delete(code); else next.add(code); return next; });

  async function start() {
    if (!plan) return;
    setBusy(true); setError(null);
    try {
      const out = await approval.guard(() => api.startIdsRollout(job.id, {
        preview_token: plan.token, acknowledged_risks: Array.from(ticked), ...(plan.needs_confirm_name ? { confirm_name: typed.trim() } : {}),
      }));
      if (out.pending) {
        toast.show(t("ids.rollout.requested"), "success");
        onStarted(null);
        return;
      }
      toast.show(t("ids.rollout.started", { name: job.profile_name }), "success");
      onStarted(out.value);
    } catch (e) { setError(errorMessage(e, "review.pushFailed")); setPlan(null); setReload((n) => n + 1); }
    finally { setBusy(false); }
  }

  return (
    <Modal title={t("ids.rollout.review.title")} onClose={() => { if (!busy) onClose(); }} wide>
      <div className="max-h-[70vh] space-y-4 overflow-y-auto pr-1" data-testid="ids-rollout-review">
        <p className="font-medium text-slate-700">{job.profile_name}</p>
        <ApprovalBadge kind="ids_rollout" id={job.id} hint className="mb-1" />
        {loading && <Loading className="py-4">{t("common.loading")}</Loading>}
        {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
        {plan && (
          <>
            {groupFindings(plan.blocks, (b) => text("blocks", b)).map((g, i) => <p key={`${g.items[0].code}:${i}`} role="alert" className="rounded-lg border border-red-300 bg-red-50 p-3 text-sm text-red-800">{groupLabel(g)}</p>)}
            <div className="space-y-3" data-testid="ids-review-waves">
              <p className="flex items-center gap-1.5 text-sm text-slate-500">{t("ids.rollout.review.order")}<InfoTip text={t("ids.rollout.review.orderInfo")} size={13} /></p>
              {plan.waves.map((wave) => (
                <div key={wave.index} className="rounded-xl border border-slate-200 p-3" data-testid={`ids-review-wave-${wave.index}`}>
                  <p className="mb-1 text-sm font-medium text-slate-900">
                    {wave.label || t("ids.rollout.waveName", { n: wave.index + 1 })}
                    <span className="ml-2 text-xs font-normal text-slate-500">{t("ids.rollout.soakShort", { minutes: wave.soak_minutes })}</span>
                  </p>
                  <ul className="space-y-1">
                    {plan.rows.filter((r) => r.wave === wave.index).sort((a, b) => a.position - b.position).map((r) => (
                      <li key={r.host_id} className="flex flex-wrap items-center gap-2 text-sm" data-testid={`ids-review-row-${r.host_name}`}>
                        <span>{r.host_name}</span>
                        {r.cluster_name && <span className="text-xs text-slate-500">{r.cluster_name}</span>}
                        {r.canary && <Badge tone="info">{t("ids.plan.canary")}</Badge>}
                        {r.blocks.length > 0 && <Badge tone="danger">{t("ids.rollout.review.blocked")}</Badge>}
                      </li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>
            {plan.warnings.length > 0 && <ul className="list-disc space-y-1 pl-5 text-sm text-slate-600">{groupFindings(plan.warnings, (w) => text("warnings", w)).map((g, i) => <li key={`${g.items[0].code}:${i}`}>{groupLabel(g)}</li>)}</ul>}
            {riskCodes.length > 0 && (
              <fieldset className="space-y-2" data-testid="ids-review-risks">
                <legend className="mb-1 text-sm font-medium text-slate-700">{t("ids.review.risks")}</legend>
                {riskCodes.map((code) => (
                  <label key={code} className="flex items-start gap-2 rounded-lg bg-flame-50 p-2 text-sm text-flame-800">
                    <input type="checkbox" className="mt-1" checked={ticked.has(code)} onChange={() => toggle(code)} data-testid={`ids-ack-${code}`} />
                    <span>{plan.risks.some((r) => r.code === code) ? groupFindings(plan.risks.filter((r) => r.code === code), (r) => text("risks", r)).map((g, i) => <span key={i} className="block">{groupLabel(g)}</span>) : t(findingKey("risks", code), { host: "" })}</span>
                  </label>
                ))}
              </fieldset>
            )}
            <div className="rounded-lg border border-slate-200 p-3 text-sm text-slate-600" data-testid="ids-review-download">
              <p>{plan.download_plan.length > 0 ? t("ids.rollout.review.download", { size: downloadSummary({ rows: plan.download_plan, bytes_per_run: plan.download_bytes }, locale).size, count: plan.download_plan.length }) : t("ids.rollout.review.downloadNone")}</p>
              {plan.token_property && <p className="mt-1">{t(plan.token_set ? "ids.rollout.review.tokenSet" : "ids.rollout.review.tokenMissing", { property: plan.token_property })}</p>}
            </div>
            {plan.needs_confirm_name && (
              <div className="rounded-lg border-2 border-red-300 p-3" data-testid="ids-ips-step">
                <p className="text-sm font-medium text-red-700">{t("ids.rollout.review.ipsTitle", { count: plan.rows.length, canary, seconds: plan.observe_seconds ?? 0 })}</p>
                <label className="mt-2 block text-sm text-slate-700">{t("ids.review.typeName", { name: job.profile_name })}
                  <input className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm" value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" />
                </label>
                {typed !== "" && !nameOk && <p className="mt-1 text-xs text-red-700">{t("ids.review.nameMismatch")}</p>}
              </div>
            )}
            <div className="space-y-2">
              <PermissionLock missing={lacksDeploy} text={t("ids.lock.deploy")}>
                <Button disabled={busy || loading || !ready || !!lacksDeploy} loading={busy} onClick={() => void start()}>
                  {busy ? t(needsApproval ? "approvals.requesting" : "review.pushing") : t(needsApproval ? "approvals.requestButton" : "ids.rollout.review.start")}
                </Button>
              </PermissionLock>
              {unticked.length > 0 && <p className="text-xs text-slate-500">{t("ids.review.tickFirst", { count: unticked.length })}</p>}
              {plan.observe_seconds != null && <p className="flex items-center gap-1.5 text-xs text-slate-500">{t("ids.review.watchShort", { seconds: plan.observe_seconds })}<InfoTip text={t("ids.review.watchInfo")} size={13} /></p>}
            </div>
          </>
        )}
      </div>
    </Modal>
  );
}
