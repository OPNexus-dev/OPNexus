"use client";

import { useConfirm } from "@/components/ui/Confirm";
import { ApprovalBadge, useApproval } from "@/components/ApprovalRequestDialog";
import { api, CategoryCreate, CategoryFinding, CategoryPreview, CategoryRevision, CategoryTargetCheck, FirewallCategory } from "@/lib/api";
import { InfoTip } from "@/components/ui/Tooltip";
import { Button } from "@/components/ui/Button";
import { useCan } from "@/lib/usePermissions";
import { WriteLock } from "@/components/ui/WriteLock";
import { Modal } from "@/components/ui/Modal";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { deployToast } from "@/lib/deployOutcome";
import { useToast } from "@/components/ui/Toast";
import { useLanguage } from "@/components/LanguageProvider";
import { Loading } from "@/components/ui/Loading";
import Link from "next/link";
import { useEffect, useState } from "react";
import { reviewValue } from "@/lib/reviewValue";
import { reviewActionClass } from "@/lib/firewallTwins";
import { deployMessageClass } from "@/lib/deployMessage";

function display(value: unknown): string { return value == null || value === "" ? "—" : typeof value === "object" ? JSON.stringify(value) : String(value); }

/** What the person sees of one category before it is rolled out: the preview, and the read-only check of each target (rights, a category of the same name that is taken over, the HA sync item). */
export function CategoryReview({ category, mode, onClose, onDeployed, onRestore, onChanged }: {
  category: FirewallCategory; mode: "preview" | "history"; onClose: () => void;
  onDeployed: () => void; onChanged: () => void; onRestore: (snapshot: CategoryCreate) => void;
}) {
  const [plan, setPlan] = useState<CategoryPreview | null>(null);
  const [targets, setTargets] = useState<CategoryTargetCheck | null>(null);
  const [revisions, setRevisions] = useState<CategoryRevision[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  // The read-only look at the targets runs next to the preview; the roll-out waits for its answer (also a failed one), so a hint such as "a category of this name is taken over" is never missed.
  const [checking, setChecking] = useState(true);
  const [reload, setReload] = useState(0);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  const { t, ts, errorMessage, locale } = useLanguage();
  const confirmAction = useConfirm();
  const approval = useApproval({ onAsk: () => setBusy(false) });
  const canDeploy = useCan("policy.deploy");
  const lacksDeploy = useMissingPermission("policy.deploy");
  const needsApproval = approval.requires(plan?.hosts.filter((h) => h.action !== "disabled").map((h) => h.host_id), "policy");
  const fieldLabel = (field: string) => (`categories.${field}` !== t(`categories.${field}`) ? t(`categories.${field}`) : field);
  // The findings come as codes with parameters: the text of a preview finding is categories.preview.<code>, that of a target check network.blocks|warnings.<code>.
  const previewText = (w: CategoryFinding) => t(`categories.preview.${w.code}`, (w.params ?? {}) as Record<string, string | number>);
  const checkText = (kind: "blocks" | "warnings", w: CategoryFinding) => t(`network.${kind}.${w.code}`, (w.params ?? {}) as Record<string, string | number>);
  useEffect(() => {
    let active = true;
    setLoading(true);
    setChecking(mode === "preview");
    async function load() {
      try {
        if (mode === "preview") {
          const data = await api.previewCategory(category.id);
          if (active) setPlan(data);
          // Read-only look at the targets; a failure shows nothing.
          api.categoryTargetCheck(category.id).then((c) => { if (active) setTargets(c); }).catch(() => { if (active) setTargets(null); }).finally(() => { if (active) setChecking(false); });
        } else { const data = await api.categoryRevisions(category.id); if (active) setRevisions(data); }
      } catch (e) { if (active) setError(errorMessage(e, "review.loadFailed")); }
      finally { if (active) setLoading(false); }
    }
    load();
    return () => { active = false; };
  }, [category.id, mode, reload, errorMessage]);
  const blocked = (targets?.hosts ?? []).some((h) => h.blocks.length > 0);
  async function push() {
    if (!plan) return;
    setBusy(true); setError(null);
    try {
      const out = await approval.guard(() => api.deployCategory(category.id, plan.token));
      if (out.pending) return;
      deployToast(toast, t, t("categories.deployed", { name: category.name }), out.value); onDeployed();
    }
    catch (e) { setError(errorMessage(e, "review.pushFailed")); setPlan(null); onChanged(); }
    finally { setBusy(false); }
  }
  async function act(host: CategoryPreview["hosts"][number], action: "remove" | "rollback") {
    if (!plan) return;
    const question = action === "remove"
      ? t("categories.removeConfirm", { name: category.name, host: host.host_name })
      : t("review.rule.rollbackConfirm", { host: host.host_name });
    if (!(await confirmAction(question))) return;
    setBusy(true); setError(null); setNotice(null);
    try {
      if (action === "remove") { const out = await approval.guard(() => api.removeCategoryPreviousTarget(category.id, host.host_id, plan.token)); if (out.pending) return; }
      else await api.retryCategoryRollback(category.id, host.host_id, plan.token);
      setNotice(action === "remove" ? t("categories.removed", { host: host.host_name }) : t("review.rollbackDone", { host: host.host_name }));
    } catch (e) { setError(errorMessage(e, "review.actionFailed")); }
    finally { setBusy(false); setPlan(null); setReload(n => n + 1); onChanged(); }
  }
  return <Modal title={mode === "preview" ? t("review.previewTitle") : t("categories.historyTitle")} onClose={() => { if (!busy) onClose(); }}>
    <p className="mb-4 font-medium text-slate-700">{category.name}</p>
    <ApprovalBadge kind="category" id={category.id} hint className="-mt-2 mb-4" />
    {loading && <Loading className="py-4">{t("common.loading")}</Loading>}
    {error && <p role="alert" className="mb-4 rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
    {notice && <p role="status" className="mb-4 rounded-lg bg-emerald-50 p-3 text-sm text-emerald-800">{notice}</p>}
    {!loading && <Button variant="ghost" disabled={busy} onClick={() => { setError(null); setPlan(null); setTargets(null); setReload(n => n + 1); }}>{t("review.reload")}</Button>}
    {plan && <div className="space-y-4">
      <p className="text-sm text-slate-500">{t("categories.preview.basis")}</p>
      {plan.warnings.map(w => <p key={w.code} className="rounded-lg bg-flame-50 p-3 text-sm text-flame-800">{previewText(w)}</p>)}
      {plan.hosts.length === 0 && <div className="space-y-2"><p className="text-sm text-slate-500">{t("categories.noTargets")}</p><Button onClick={() => onRestore(category)}>{t("review.assignTargets")}</Button></div>}
      {plan.hosts.map(h => {
        const check = targets?.hosts.find((c) => c.host_id === h.host_id);
        return <div key={h.host_id} className="rounded-xl border border-slate-200 p-3">
          <div className="flex flex-wrap justify-between gap-2 text-sm"><strong>{h.host_name}</strong><span className={reviewActionClass(h.action === "create" && check?.warnings.some((w) => w.code === "category_will_link") ? "linked" : h.action)}>{t(`review.actions.${h.action === "create" && check?.warnings.some((w) => w.code === "category_will_link") ? "linked" : h.action}`)}</span></div>
          {h.message && <p className={`mt-2 break-words text-sm ${deployMessageClass(h.message)}`}>{ts(h.message)}</p>}
          {check?.blocks.map((b) => <p key={b.code} role="alert" className="mt-2 rounded-lg bg-red-50 p-2 text-sm text-red-700">{checkText("blocks", b)}</p>)}
          {check?.warnings.map((w) => <p key={w.code} className="mt-2 rounded-lg bg-flame-50 p-2 text-sm text-flame-800">{checkText("warnings", w)}</p>)}
          {h.can_remove && <WriteLock permission="policy.deploy"><Button className="mt-3" variant="danger" disabled={busy || loading || !canDeploy} onClick={() => act(h, "remove")}>{t("review.removeFromHost")}</Button></WriteLock>}
          {h.can_retry_rollback && <WriteLock permission="policy.deploy"><Button className="mt-3" variant="secondary" disabled={busy || loading || !canDeploy} onClick={() => act(h, "rollback")}>{t("review.retryRollback")}</Button></WriteLock>}
          {(h.action === "disabled" || (h.action === "retained" && !h.can_remove && !h.can_retry_rollback)) && <p className="mt-2 text-sm text-slate-500">{t("review.actionsRequireHost")} <Link className="text-sky-700 underline" href={`/hosts/${h.host_id}`}>{t("review.viewHost")}</Link></p>}
          {h.changes.length > 0 && h.action !== "disabled" && <table className="mt-3 w-full table-fixed text-left text-xs"><thead><tr className="text-slate-400"><th className="w-1/3">{t("review.colField")}</th><th>{t("review.colBefore")}</th><th>{t("review.colDraft")}</th></tr></thead><tbody>
            {h.changes.map(c => <tr key={c.field} className="border-t border-slate-100"><td className="break-words py-2 pr-2">{fieldLabel(c.field)}</td><td className="break-words pr-2 text-slate-500">{reviewValue(t, c.field, c.before, display(c.before))}</td><td className="break-words text-blue-800">{reviewValue(t, c.field, c.after, display(c.after))}</td></tr>)}
          </tbody></table>}
        </div>;
      })}
      {!plan.can_deploy && plan.hosts.length > 0 && plan.hosts.every(h => h.action === "unchanged") && <p className="rounded-lg bg-emerald-50 p-3 text-sm text-emerald-800">{t("review.allInSync")}</p>}
      {plan.can_deploy && <div className="space-y-2">
        <PermissionLock missing={lacksDeploy} text={t("categories.lockDeploy")}>
          <Button disabled={busy || loading || checking || blocked || !!lacksDeploy} onClick={push} loading={busy}>{busy ? t(needsApproval ? "approvals.requesting" : "review.pushing") : t(needsApproval ? "approvals.requestButton" : "review.deployNow")}</Button>
        </PermissionLock>
        {checking && <p role="status" className="text-xs text-slate-500">{t("categories.checkingTargets")}</p>}
        <p className="flex items-center gap-1.5 text-xs text-slate-500">{t(needsApproval ? "approvals.pushShort" : "review.pushShort")}<InfoTip text={t("review.pushInfo")} size={13} /></p>
      </div>}
    </div>}
    {mode === "history" && !loading && <div className="space-y-3">
      <p className="flex items-center gap-1.5 text-sm font-medium text-slate-700">{t("review.historyTitle")}<InfoTip text={t("review.historyHintGroups")} /></p>
      {revisions.length === 0 && <p className="py-3 text-sm text-slate-500">{t("categories.noHistory")}</p>}
      {revisions.map((r, i) => <div key={r.id} className="rounded-xl border border-slate-200 p-3 text-sm">
        <div className="flex justify-between gap-2"><strong>{t("review.version", { n: revisions.length - i })}</strong><span className="text-slate-500">{new Date(r.created_at).toLocaleString(locale)}</span></div>
        <p className="mt-1 text-slate-500">{ts(r.note)}</p>
        <p className="my-2 break-words">{r.snapshot.name} · {r.snapshot.color ? `#${r.snapshot.color}` : t("categories.colorNone")}</p>
        <Button variant="ghost" disabled={category.deployments.some(d => ["pending", "revert_failed"].includes(d.status))} onClick={() => onRestore(r.snapshot)}>{t("review.adoptAsDraft")}</Button>
      </div>)}
    </div>}
  </Modal>;
}
