"use client";

import { useConfirm } from "@/components/ui/Confirm";
import { ApprovalBadge, useApproval } from "@/components/ApprovalRequestDialog";
import { withManagementAck } from "@/lib/managementAck";
import { ManagementGuardHint, ManagementGuardState, NO_GUARD, guardAcknowledged, guardPending } from "@/components/ManagementGuardHint";
import { CapacityHint, CapacityState, NO_CAPACITY, capacityBlocks } from "@/components/CapacityHint";
import { api, PolicyAlias, PolicyAliasCreate, PolicyAliasRevision, RulePreview } from "@/lib/api";
import { InfoTip } from "@/components/ui/Tooltip";
import { Button } from "@/components/ui/Button";
import { useCan } from "@/lib/usePermissions";
import { WriteLock } from "@/components/ui/WriteLock";
import { Modal } from "@/components/ui/Modal";
import { LongLines } from "@/components/LongLines";
import { deployToast } from "@/lib/deployOutcome";
import { useToast } from "@/components/ui/Toast";
import { categoryCell } from "@/lib/categoryAssign";
import { useCategories } from "@/lib/useCategories";
import { useLanguage } from "@/components/LanguageProvider";
import { FirewallTwinNote } from "@/components/FirewallTwinNote";
import { LiveStateHint } from "@/components/LiveStateHint";
import { twinActionKey, twinBlocks, twinOf, useFirewallTwins, reviewActionClass } from "@/lib/firewallTwins";
import Link from "next/link";
import { useCallback, useEffect, useState } from "react";


import { Loading } from "@/components/ui/Loading";
import { reviewValue } from "@/lib/reviewValue";
import { GeoIpStatusNote } from "@/components/GeoIpFields";
import { deployMessageClass } from "@/lib/deployMessage";
export function AliasReview({ alias, mode, onClose, onDeployed, onRestore, onChanged }: {
  alias: PolicyAlias; mode: "preview" | "history"; onClose: () => void;
  onDeployed: () => void; onChanged: () => void; onRestore: (snapshot: PolicyAliasCreate) => void;
}) {
  const [plan, setPlan] = useState<RulePreview | null>(null);
  const [revisions, setRevisions] = useState<PolicyAliasRevision[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [reload, setReload] = useState(0);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [guard, setGuard] = useState<ManagementGuardState>(NO_GUARD);
  const onGuard = useCallback((state: ManagementGuardState) => setGuard(state), []);
  const [liveDiffers, setLiveDiffers] = useState(false);
  const [liveCompared, setLiveCompared] = useState(false);
  const [capacity, setCapacity] = useState<CapacityState>(NO_CAPACITY);
  const onCapacity = useCallback((state: CapacityState) => setCapacity(state), []);
  const toast = useToast();
  const { t, ts, errorMessage, locale } = useLanguage();
  const confirmAction = useConfirm();
  const approval = useApproval({ onAsk: () => setBusy(false) });
  const canDeploy = useCan("policy.deploy");
  const twins = useFirewallTwins(() => api.aliasTwins(alias.id), `${alias.id}:${reload}`, mode === "preview");
  const needsApproval = approval.requires(plan?.hosts.filter((h) => h.action !== "disabled").map((h) => h.host_id), "policy");
  const categories = useCategories();
  const cell = (field: string, value: string | null) => (field === "categories" ? categoryCell(value, categories.byId) : reviewValue(t, field, value, value ?? undefined));
  // "proto" of an alias is its IP version (GeoIP, ASN), not the protocol of other objects: no entry in the shared field names.
  const fieldLabel = (field: string) => (field === "proto" ? t("asnAlias.versions") : `fields.${field}` !== t(`fields.${field}`) ? t(`fields.${field}`) : field);
  useEffect(() => {
    let active = true;
    setLoading(true);
    async function load() {
      try {
        if (mode === "preview") { const data = await api.previewAlias(alias.id); if (active) setPlan(data); }
        else { const data = await api.aliasRevisions(alias.id); if (active) setRevisions(data); }
      } catch (e) { if (active) setError(errorMessage(e, "review.loadFailed")); }
      finally { if (active) setLoading(false); }
    }
    load();
    return () => { active = false; };
  }, [alias.id, mode, reload, errorMessage]);
  async function push() {
    if (!plan) return;
    setBusy(true); setError(null);
    try {
      // A rule that names this alias may let the management traffic through only because of what it holds: the server says so (R12).
      const out = await approval.guard(() => withManagementAck((ack) => api.deployAlias(alias.id, plan.token, ack || guardAcknowledged(guard)), (hosts) => confirmAction(t("rules.management.askAnywayAlias", { hosts }), { danger: true })));
      if (out.pending) return;
      const done = out.value;
      if (done.declined) return;
      deployToast(toast, t, t("review.alias.deployed", { name: alias.name }), done.value); onDeployed();
    }
    catch (e) { setError(errorMessage(e, "review.pushFailed")); setPlan(null); onChanged(); }
    finally { setBusy(false); }
  }
  async function act(host: RulePreview["hosts"][number], action: "remove" | "rollback") {
    if (!plan) return;
    const question = action === "remove"
      ? t("review.alias.removeConfirm", { name: alias.name, host: host.host_name })
      : t("review.alias.rollbackConfirm", { host: host.host_name });
    if (!(await confirmAction(question))) return;
    setBusy(true); setError(null); setNotice(null);
    try {
      if (action === "remove") { const out = await approval.guard(() => api.removeAliasPreviousTarget(alias.id, host.host_id, plan.token)); if (out.pending) return; }
      else await api.retryAliasRollback(alias.id, host.host_id, plan.token);
      setNotice(action === "remove" ? t("review.alias.removed", { host: host.host_name }) : t("review.rollbackDone", { host: host.host_name }));
    } catch (e) { setError(errorMessage(e, "review.actionFailed")); }
    finally { setBusy(false); setPlan(null); setReload(n => n + 1); onChanged(); }
  }
  return <Modal title={mode === "preview" ? t("review.previewTitle") : t("review.alias.historyTitle")} onClose={() => { if (!busy) onClose(); }}>
    <p className="mb-4 font-medium text-slate-700">{alias.name}</p>
    <ApprovalBadge kind="alias" id={alias.id} hint className="-mt-2 mb-4" />
    {loading && <Loading className="py-4">{t("common.loading")}</Loading>}
    {error && <p role="alert" className="mb-4 rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
    {notice && <p role="status" className="mb-4 rounded-lg bg-emerald-50 p-3 text-sm text-emerald-800">{notice}</p>}
    {!loading && <Button variant="ghost" disabled={busy} onClick={() => { setError(null); setPlan(null); setReload(n => n + 1); }}>{t("review.reload")}</Button>}
    {plan && <div className="space-y-4">
      {plan.basis && !(liveCompared && plan.hosts.length > 0) && <p className="text-sm text-slate-500">{ts(plan.basis)}</p>}
      {plan.warnings.map(w => <p key={w} className="rounded-lg bg-flame-50 p-3 text-sm text-flame-800">{ts(w)}</p>)}
      {(plan.category_blocks ?? []).map((b) => <p key={`${b.code}-${JSON.stringify(b.params)}`} role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-800">{t(`network.blocks.${b.code}`, (b.params ?? {}) as Record<string, string | number>)}</p>)}
      {/* The capacity warning belongs above the long change lists: below them it sits off screen (V-10). */}
      {plan.can_deploy && <CapacityHint check={() => api.aliasCapacityCheck(alias.id)} checkKey={`${alias.id}:${plan.token}`} onChange={onCapacity} />}
      {plan.geoip && <GeoIpStatusNote rows={plan.geoip} />}
      {mode === "preview" && plan.hosts.length > 0 && <LiveStateHint kind="alias" check={() => api.aliasLiveState(alias.id)} checkKey={`${alias.id}:${plan.token}:${reload}`} onChange={setLiveDiffers} onCompared={setLiveCompared} />}
      {plan.hosts.length === 0 && <div className="space-y-2"><p className="text-sm text-slate-500">{t("review.alias.noTargets")}</p><Button onClick={() => onRestore(alias)}>{t("review.assignTargets")}</Button></div>}
      {plan.hosts.map(h => <div key={h.host_id} className="rounded-xl border border-slate-200 p-3">
        <div className="flex flex-wrap justify-between gap-2 text-sm"><strong>{h.host_name}</strong><span className={reviewActionClass(twinActionKey(twins, h.host_id, h.action))}>{t(`review.actions.${twinActionKey(twins, h.host_id, h.action)}`)}</span></div>
        <FirewallTwinNote twin={twinOf(twins, h.host_id)} />
        {h.message && <p className={`mt-2 break-words text-sm ${deployMessageClass(h.message)}`}>{ts(h.message)}</p>}
        {h.can_remove && <WriteLock permission="policy.deploy"><Button className="mt-3" variant="danger" disabled={busy || loading || !canDeploy} onClick={() => act(h, "remove")}>{t("review.removeFromHost")}</Button></WriteLock>}
        {h.can_retry_rollback && <WriteLock permission="policy.deploy"><Button className="mt-3" variant="secondary" disabled={busy || loading || !canDeploy} onClick={() => act(h, "rollback")}>{t("review.retryRollback")}</Button></WriteLock>}
        {(h.action === "disabled" || (h.action === "retained" && !h.can_remove && !h.can_retry_rollback)) && <p className="mt-2 text-sm text-slate-500">{t("review.actionsRequireHost")} <Link className="text-sky-700 underline" href={`/hosts/${h.host_id}`}>{t("review.viewHost")}</Link></p>}
        {h.changes.length > 0 && h.action !== "disabled" && <table className="mt-3 w-full table-fixed text-left text-xs"><thead><tr className="text-slate-400"><th className="w-1/3">{t("review.colField")}</th><th>{t("review.colBefore")}</th><th>{t("review.colDraft")}</th></tr></thead><tbody>
          {h.changes.map(c => <tr key={c.field} className="border-t border-slate-100"><td className="break-words py-2 pr-2">{fieldLabel(c.field)}</td><td className="pr-2 align-top"><LongLines className="break-words whitespace-pre-wrap text-slate-500" text={cell(c.field, c.before) || "—"} /></td><td className="align-top"><LongLines className="break-words whitespace-pre-wrap text-blue-800" text={cell(c.field, c.after) || "—"} /></td></tr>)}
        </tbody></table>}
      </div>)}
      {!plan.can_deploy && !liveDiffers && plan.hosts.length > 0 && plan.hosts.every(h => h.action === "unchanged") && <p className="rounded-lg bg-emerald-50 p-3 text-sm text-emerald-800">{t("review.allInSync")}</p>}
      {plan.can_deploy && <ManagementGuardHint kind="alias" check={() => api.aliasManagementCheck(alias.id)} checkKey={`${alias.id}:${plan.token}`} onChange={onGuard} />}
      {plan.can_deploy && <div className="space-y-2"><WriteLock permission="policy.deploy"><Button disabled={busy || loading || twinBlocks(twins) || guardPending(guard) || capacityBlocks(capacity) || !canDeploy} onClick={push} loading={busy}>{busy ? t(needsApproval ? "approvals.requesting" : "review.pushing") : t(needsApproval ? "approvals.requestButton" : "review.deployNow")}</Button></WriteLock><p className="flex items-center gap-1.5 text-xs text-slate-500">{t(needsApproval ? "approvals.pushShort" : "review.pushShort")}<InfoTip text={t("review.alias.pushInfo")} size={13} /></p></div>}
    </div>}
    {mode === "history" && !loading && <div className="space-y-3">
      <p className="flex items-center gap-1.5 text-sm font-medium text-slate-700">{t("review.historyTitle")}<InfoTip text={t("review.historyHintGroups")} /></p>
      {revisions.length === 0 && <p className="py-3 text-sm text-slate-500">{t("review.alias.noHistory")}</p>}
      {revisions.map((r, i) => <div key={r.id} className="rounded-xl border border-slate-200 p-3 text-sm">
        <div className="flex justify-between gap-2"><strong>{t("review.version", { n: revisions.length - i })}</strong><span className="text-slate-500">{new Date(r.created_at).toLocaleString(locale)}</span></div>
        <p className="mt-1 text-slate-500">{ts(r.note)}</p>
        <p className="my-2 break-words whitespace-pre-wrap">{r.snapshot.name} · {r.snapshot.type} · {r.snapshot.content}</p>
        <Button variant="ghost" disabled={alias.deployments.some(d => ["pending", "revert_failed"].includes(d.status))} onClick={() => onRestore(r.snapshot)}>{t("review.adoptAsDraft")}</Button>
      </div>)}
    </div>}
  </Modal>;
}
