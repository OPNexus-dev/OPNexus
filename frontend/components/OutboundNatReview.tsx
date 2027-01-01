"use client";

import { useConfirm } from "@/components/ui/Confirm";
import { ApprovalBadge, useApproval } from "@/components/ApprovalRequestDialog";
import { api, OutboundNat, OutboundNatCreate, NatPreview, OutboundNatRevision } from "@/lib/api";
import { InfoTip } from "@/components/ui/Tooltip";
import { Button } from "@/components/ui/Button";
import { useCan } from "@/lib/usePermissions";
import { WriteLock } from "@/components/ui/WriteLock";
import { Modal } from "@/components/ui/Modal";
import { deployToast } from "@/lib/deployOutcome";
import { useToast } from "@/components/ui/Toast";
import { useLanguage } from "@/components/LanguageProvider";
import { FirewallTwinNote } from "@/components/FirewallTwinNote";
import { twinActionKey, twinBlocks, twinOf, useFirewallTwins, reviewActionClass } from "@/lib/firewallTwins";
import Link from "next/link";
import { useEffect, useState } from "react";

import { Loading } from "@/components/ui/Loading";
import { reviewValue } from "@/lib/reviewValue";
import { natFieldLabel } from "@/lib/natReview";
import { deployMessageClass } from "@/lib/deployMessage";
function display(value: unknown): string { return value == null || value === "" ? "—" : typeof value === "object" ? JSON.stringify(value) : String(value); }


export function OutboundNatReview({ rule, mode, onClose, onDeployed, onRestore, onChanged }: {
  rule: OutboundNat; mode: "preview" | "history"; onClose: () => void;
  onDeployed: () => void; onChanged: () => void; onRestore: (snapshot: OutboundNatCreate) => void;
}) {
  const [plan, setPlan] = useState<NatPreview | null>(null);
  const [revisions, setRevisions] = useState<OutboundNatRevision[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [reload, setReload] = useState(0);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  const { t, ts, errorMessage, locale } = useLanguage();
  const confirmAction = useConfirm();
  const approval = useApproval({ onAsk: () => setBusy(false) });
  const canDeploy = useCan("policy.deploy");
  const twins = useFirewallTwins(() => api.outboundNatTwins(rule.id), `${rule.id}:${reload}`, mode === "preview");
  const needsApproval = approval.requires(plan?.hosts.filter((h) => h.action !== "disabled").map((h) => h.host_id), "policy");
  const fieldLabel = (field: string) => natFieldLabel(t, field, true);          // readable names instead of the draft's field names (RV18a, B1)
  useEffect(() => {
    let active = true;
    setLoading(true);
    async function load() {
      try {
        if (mode === "preview") { const data = await api.previewOutboundNat(rule.id);
          const targets = data.hosts.filter(h => rule.effective_host_ids.includes(h.host_id) && h.action !== "disabled");
          const modes = await Promise.all(targets.map(h => api.getOutboundMode(h.host_id)));
          data.warnings.push(...modes.map(m => t("review.outboundMode", { host: m.host_name, mode: m.mode }) + (m.can_deploy ? "" : t("review.outboundBlocked"))));
          data.can_deploy = data.can_deploy && modes.every(m => m.can_deploy);
          if (active) setPlan(data); }
        else { const data = await api.outboundNatRevisions(rule.id); if (active) setRevisions(data); }
      } catch (e) { if (active) setError(errorMessage(e, "review.loadFailed")); }
      finally { if (active) setLoading(false); }
    }
    load();
    return () => { active = false; };
  }, [rule.id, mode, reload, errorMessage, t, rule.effective_host_ids]);
  async function push() {
    if (!plan) return;
    setBusy(true); setError(null);
    try { const out = await approval.guard(() => api.deployOutboundNat(rule.id, plan.token)); if (out.pending) return; deployToast(toast, t, t("review.rule.deployed", { name: rule.description }), out.value); onDeployed(); }
    catch (e) { setError(errorMessage(e, "review.pushFailed")); setPlan(null); onChanged(); }
    finally { setBusy(false); }
  }
  async function act(host: NatPreview["hosts"][number], action: "remove" | "rollback") {
    if (!plan) return;
    const question = action === "remove"
      ? t("review.rule.removeConfirm", { name: rule.description, host: host.host_name })
      : t("review.rule.rollbackConfirm", { host: host.host_name });
    if (!(await confirmAction(question))) return;
    setBusy(true); setError(null); setNotice(null);
    try {
      if (action === "remove") { const out = await approval.guard(() => api.removeOutboundNatPreviousTarget(rule.id, host.host_id, plan.token)); if (out.pending) return; }
      else await api.retryOutboundNatRollback(rule.id, host.host_id, plan.token);
      setNotice(action === "remove" ? t("review.rule.removed", { host: host.host_name }) : t("review.rollbackDone", { host: host.host_name }));
    } catch (e) { setError(errorMessage(e, "review.actionFailed")); }
    finally { setBusy(false); setPlan(null); setReload(n => n + 1); onChanged(); }
  }
  return <Modal title={mode === "preview" ? t("review.previewTitle") : t("review.rule.historyTitle")} onClose={() => { if (!busy) onClose(); }}>
    <p className="mb-4 font-medium text-slate-700">{rule.description}</p>
    <ApprovalBadge kind="outbound_nat" id={rule.id} hint className="-mt-2 mb-4" />
    {loading && <Loading className="py-4">{t("common.loading")}</Loading>}
    {error && <p role="alert" className="mb-4 rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
    {notice && <p role="status" className="mb-4 rounded-lg bg-emerald-50 p-3 text-sm text-emerald-800">{notice}</p>}
    {!loading && <Button variant="ghost" disabled={busy} onClick={() => { setError(null); setPlan(null); setReload(n => n + 1); }}>{t("review.reload")}</Button>}
    {plan && <div className="space-y-4">
      <p className="text-sm text-slate-500">{ts(plan.basis)}</p>
      {plan.warnings.map(w => <p key={w} className="rounded-lg bg-flame-50 p-3 text-sm text-flame-800">{ts(w)}</p>)}
      {plan.hosts.length === 0 && <div className="space-y-2"><p className="text-sm text-slate-500">{t("review.rule.noTargets")}</p><Button onClick={() => onRestore(rule)}>{t("review.assignTargets")}</Button></div>}
      {plan.hosts.map(h => <div key={h.host_id} className="rounded-xl border border-slate-200 p-3">
        <div className="flex flex-wrap justify-between gap-2 text-sm"><strong>{h.host_name}</strong><span className={reviewActionClass(twinActionKey(twins, h.host_id, h.action))}>{t(`review.actions.${twinActionKey(twins, h.host_id, h.action)}`)}</span></div>
        <FirewallTwinNote twin={twinOf(twins, h.host_id)} />
        {h.message && <p className={`mt-2 break-words text-sm ${deployMessageClass(h.message)}`}>{ts(h.message)}</p>}
        {h.can_remove && <WriteLock permission="policy.deploy"><Button className="mt-3" variant="danger" disabled={busy || loading || !canDeploy} onClick={() => act(h, "remove")}>{t("review.removeFromHost")}</Button></WriteLock>}
        {h.can_retry_rollback && <WriteLock permission="policy.deploy"><Button className="mt-3" variant="secondary" disabled={busy || loading || !canDeploy} onClick={() => act(h, "rollback")}>{t("review.retryRollback")}</Button></WriteLock>}
        {(h.action === "disabled" || (h.action === "retained" && !h.can_remove && !h.can_retry_rollback)) && <p className="mt-2 text-sm text-slate-500">{t("review.actionsRequireHost")} <Link className="text-sky-700 underline" href={`/hosts/${h.host_id}`}>{t("review.viewHost")}</Link></p>}
        {h.changes.length > 0 && h.action !== "disabled" && <table className="mt-3 w-full table-fixed text-left text-xs"><thead><tr className="text-slate-400"><th className="w-1/3">{t("review.colField")}</th><th>{t("review.colBefore")}</th><th>{t("review.colDraft")}</th></tr></thead><tbody>
          {h.changes.map(c => <tr key={c.field} className="border-t border-slate-100"><td className="break-words py-2 pr-2">{fieldLabel(c.field)}</td><td className="break-words pr-2 text-slate-500">{reviewValue(t, c.field, c.before, display(c.before))}</td><td className="break-words text-blue-800">{reviewValue(t, c.field, c.after, display(c.after))}</td></tr>)}
        </tbody></table>}
      </div>)}
      {!plan.can_deploy && plan.hosts.length > 0 && plan.hosts.every(h => h.action === "unchanged") && <p className="rounded-lg bg-emerald-50 p-3 text-sm text-emerald-800">{t("review.allInSync")}</p>}
      {plan.can_deploy && <div className="space-y-2"><WriteLock permission="policy.deploy"><Button disabled={busy || loading || twinBlocks(twins) || !canDeploy} onClick={push} loading={busy}>{busy ? t(needsApproval ? "approvals.requesting" : "review.pushing") : t(needsApproval ? "approvals.requestButton" : "review.deployNow")}</Button></WriteLock><p className="flex items-center gap-1.5 text-xs text-slate-500">{t(needsApproval ? "approvals.pushShort" : "review.pushShort")}<InfoTip text={t("review.pushInfo")} size={13} /></p></div>}
    </div>}
    {mode === "history" && !loading && <div className="space-y-3">
      <p className="flex items-center gap-1.5 text-sm font-medium text-slate-700">{t("review.historyTitle")}<InfoTip text={t("review.historyHintGroups")} /></p>
      {revisions.length === 0 && <p className="py-3 text-sm text-slate-500">{t("review.rule.noHistory")}</p>}
      {revisions.map((r, i) => <div key={r.id} className="rounded-xl border border-slate-200 p-3 text-sm">
        <div className="flex justify-between gap-2"><strong>{t("review.version", { n: revisions.length - i })}</strong><span className="text-slate-500">{new Date(r.created_at).toLocaleString(locale)}</span></div>
        <p className="mt-1 text-slate-500">{ts(r.note)}</p>
        <p className="my-2 break-words">{r.snapshot.description} · {r.snapshot.source_net} → {r.snapshot.destination_net}{r.snapshot.destination_port ? `:${r.snapshot.destination_port}` : ""} → {r.snapshot.target}:{r.snapshot.target_port || t("review.originalPort")}</p>
        <Button variant="ghost" disabled={rule.deployments.some(d => ["pending", "revert_failed"].includes(d.status))} onClick={() => onRestore(r.snapshot)}>{t("review.adoptAsDraft")}</Button>
      </div>)}
    </div>}
  </Modal>;
}
