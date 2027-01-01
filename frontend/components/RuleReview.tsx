"use client";

import { useConfirm } from "@/components/ui/Confirm";
import { ApprovalBadge, useApproval } from "@/components/ApprovalRequestDialog";
import { confirmWithFinding, withManagementAck } from "@/lib/managementAck";
import { api, AuditOperation, Rule, RuleCreate, RulePreview, RuleRevision } from "@/lib/api";
import { InfoTip } from "@/components/ui/Tooltip";
import { OverlapHint } from "@/components/OverlapHint";
import { LiveStateHint } from "@/components/LiveStateHint";
import { ManagementGuardHint, ManagementGuardState, NO_GUARD, guardAcknowledged, guardPending } from "@/components/ManagementGuardHint";
import { DeployCommentField, useDeployCommentRequired } from "@/components/DeployCommentField";
import { Button } from "@/components/ui/Button";
import { useCan } from "@/lib/usePermissions";
import { WriteLock } from "@/components/ui/WriteLock";
import { Modal } from "@/components/ui/Modal";
import { deployToast } from "@/lib/deployOutcome";
import { useToast } from "@/components/ui/Toast";
import { categoryCell } from "@/lib/categoryAssign";
import { useCategories } from "@/lib/useCategories";
import { useLanguage } from "@/components/LanguageProvider";
import Link from "next/link";
import { useCallback, useEffect, useState } from "react";


import { Loading } from "@/components/ui/Loading";
import { reviewValue } from "@/lib/reviewValue";
import { badAliasNames } from "@/lib/aliasName";
import { reviewActionClass } from "@/lib/firewallTwins";
import { GuardedDeployAll, GuardedDeployButton } from "@/components/guarded-change/GuardedDeploy";
import { useGuardedChangeNav } from "@/lib/guardedChangeNav";
import { deployMessageClass } from "@/lib/deployMessage";
export function RuleReview({ rule, mode, onClose, onDeployed, onRestore, onChanged }: {
  rule: Rule; mode: "preview" | "history"; onClose: () => void;
  onDeployed: () => void; onChanged: () => void; onRestore: (snapshot: RuleCreate) => void;
}) {
  const [plan, setPlan] = useState<RulePreview | null>(null);
  const [revisions, setRevisions] = useState<RuleRevision[]>([]);
  // History view (R14): what the draft would change against what is deployed, and what happened to this rule.
  const [draftPlan, setDraftPlan] = useState<RulePreview | null>(null);
  const [events, setEvents] = useState<AuditOperation[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [reload, setReload] = useState(0);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [guard, setGuard] = useState<ManagementGuardState>(NO_GUARD);
  const onGuard = useCallback((state: ManagementGuardState) => setGuard(state), []);
  const [liveDiffers, setLiveDiffers] = useState(false);
  const [liveCompared, setLiveCompared] = useState(false);
  const [comment, setComment] = useState("");
  const commentRequired = useDeployCommentRequired();
  const toast = useToast();
  const { t, ts, errorMessage, locale } = useLanguage();
  const confirmAction = useConfirm();
  const approval = useApproval({ onAsk: () => setBusy(false) });
  const guarded_change = useGuardedChangeNav();   // guarded deploy only while Guarded Change is switched on (Settings)
  const canDeploy = useCan("policy.deploy");
  const needsApproval = approval.requires(plan?.hosts.filter((h) => h.action !== "disabled").map((h) => h.host_id), "policy");
  const categories = useCategories();
  const cell = (field: string, value: string | null) => (field === "categories" ? categoryCell(value, categories.byId) : reviewValue(t, field, value, value ?? undefined));
  const fieldLabel = (field: string) => (`fields.${field}` !== t(`fields.${field}`) ? t(`fields.${field}`) : field);
  // A source, destination or port that looks like the name of an alias but cannot be one (it starts with a digit) is refused by the firewall only at the roll-out: say so here, amber, without blocking (RV21b U4).
  const badNames = (["source_net", "destination_net", "source_port", "destination_port"] as const)
    .map((field) => ({ field, names: badAliasNames(rule[field], field.endsWith("port") ? "port" : "address") })).filter((x) => x.names.length > 0);
  useEffect(() => {
    let active = true;
    setLoading(true);
    async function load() {
      try {
        if (mode === "preview") { const data = await api.previewRule(rule.id); if (active) setPlan(data); }
        else {
          const data = await api.ruleRevisions(rule.id);
          if (active) setRevisions(data);
          // The two extras must never stop the list of versions from showing.
          const [draft, ops] = await Promise.all([
            api.previewRule(rule.id).catch(() => null),
            api.auditOperations({ kind: "rule", entity_id: rule.id, limit: 10 }).then((p) => p.items).catch(() => null),
          ]);
          if (active) { setDraftPlan(draft); setEvents(ops); }
        }
      } catch (e) { if (active) setError(errorMessage(e, "review.loadFailed")); }
      finally { if (active) setLoading(false); }
    }
    load();
    return () => { active = false; };
  }, [rule.id, mode, reload, errorMessage]);
  // the firewalls this deploy would change (the ones "Deploy guarded" can take)
  const guardedHosts = (plan?.hosts ?? []).filter(h => h.changes.length > 0 && h.action !== "disabled" && h.action !== "retained")
    .map(h => ({ host_id: h.host_id, host_name: h.host_name }));
  // One comment for this deploy, guarded or not: with the guarded box on screen the field stands above both buttons.
  const guardedBox = guarded_change.visible && mode === "preview" && !!plan?.can_deploy && guardedHosts.length > 0;
  // The revert the management warning speaks of is the one of the normal roll-out: next to "Deploy guarded" it says so and stands at that
  // button (the key keeps it, and its tick, while it moves). The guarded way has its own notes (StartNotes).
  const managementHint = mode === "preview" && !!plan && plan.hosts.length > 0 && plan.can_deploy
    ? <ManagementGuardHint key="management" ruleId={rule.id} scope={guardedBox ? t("rules.management.normalOnly") : undefined} onChange={onGuard} /> : null;
  const commentField = <DeployCommentField value={comment} onChange={setComment} required={commentRequired} disabled={busy} />;
  async function push() {
    if (!plan) return;
    setBusy(true); setError(null);
    try { const out = await approval.guard(() => api.deployRule(rule.id, plan.token, guardAcknowledged(guard), comment)); if (out.pending) return; deployToast(toast, t, t("review.rule.deployed", { name: rule.description }), out.value); onDeployed(); }
    catch (e) { setError(errorMessage(e, "review.pushFailed")); setPlan(null); onChanged(); }
    finally { setBusy(false); }
  }
  async function act(host: RulePreview["hosts"][number], action: "remove" | "rollback") {
    if (!plan) return;
    const question = action === "remove"
      ? t("review.rule.removeConfirm", { name: rule.description, host: host.host_name })
      : t("review.rule.rollbackConfirm", { host: host.host_name });
    // Taking a rule off a firewall cannot be undone from OPNexus: one question that names the finding (R12b-1).
    let early = false;
    if (action === "remove") {
      const ask = await confirmWithFinding({ check: () => api.ruleManagementCheck(rule.id, "remove", host.host_id), plain: question, risky: (hosts) => t("rules.management.askRemoval", { hosts }), confirm: confirmAction, strict: true });
      if (!ask.proceed) return;
      early = ask.acknowledged;
    } else if (!(await confirmAction(question))) return;
    setBusy(true); setError(null); setNotice(null);
    try {
      if (action === "remove") {
        const out = await approval.guard(() => withManagementAck((ack) => api.removePreviousTarget(rule.id, host.host_id, plan.token, ack || early), (hosts) => confirmAction(t("rules.management.askAnyway", { hosts }), { danger: true })));
        if (out.pending) return;
        const done = out.value;
        if (done.declined) { setBusy(false); return; }
      }
      else await api.retryRollback(rule.id, host.host_id, plan.token);
      setNotice(action === "remove" ? t("review.rule.removed", { host: host.host_name }) : t("review.rollbackDone", { host: host.host_name }));
    } catch (e) { setError(errorMessage(e, "review.actionFailed")); }
    finally { setBusy(false); setPlan(null); setReload(n => n + 1); onChanged(); }
  }
  return <Modal title={mode === "preview" ? t("review.previewTitle") : t("review.rule.historyTitle")} onClose={() => { if (!busy) onClose(); }}>
    <p className="mb-4 font-medium text-slate-700">{rule.description}</p>
    <ApprovalBadge kind="rule" id={rule.id} hint className="-mt-2 mb-4" />
    {loading && <Loading className="py-4">{t("common.loading")}</Loading>}
    {error && <p role="alert" className="mb-4 rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
    {notice && <p role="status" className="mb-4 rounded-lg bg-emerald-50 p-3 text-sm text-emerald-800">{notice}</p>}
    {!loading && <Button variant="ghost" disabled={busy} onClick={() => { setError(null); setPlan(null); setReload(n => n + 1); }}>{t("review.reload")}</Button>}
    {plan && <div className="space-y-4">
      {plan.basis && !(liveCompared && plan.hosts.length > 0) && <p className="text-sm text-slate-500">{ts(plan.basis)}</p>}
      {plan.warnings.map(w => <p key={w} className="rounded-lg bg-flame-50 p-3 text-sm text-flame-800">{ts(w)}</p>)}
      {mode === "preview" && badNames.map((b) => <p key={b.field} data-testid="bad-alias-name" className="rounded-lg bg-flame-50 p-3 text-sm text-flame-800">{t(b.field.endsWith("port") ? "review.rule.badAliasPort" : "review.rule.badAliasAddress", { field: fieldLabel(b.field), names: b.names.join(", ") })}</p>)}
      {(plan.category_blocks ?? []).map((b) => <p key={`${b.code}-${JSON.stringify(b.params)}`} role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-800">{t(`network.blocks.${b.code}`, (b.params ?? {}) as Record<string, string | number>)}</p>)}
      {(plan.deploy_blocks ?? []).map((b) => <p key={`${b.code}-${JSON.stringify(b.params)}`} role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-800">{t(`errors.${b.code}`, (b.params ?? {}) as Record<string, string | number>)}</p>)}
      {mode === "preview" && plan.hosts.length > 0 && <LiveStateHint kind="rule" guarded={guardedBox} check={() => api.ruleLiveState(rule.id)} checkKey={`${rule.id}:${plan.token}:${reload}`} onChange={setLiveDiffers} onCompared={setLiveCompared} />}
      {mode === "preview" && plan.hosts.length > 0 && <OverlapHint ruleId={rule.id} />}
      {!guardedBox && managementHint}
      {plan.hosts.length === 0 && <div className="space-y-2"><p className="text-sm text-slate-500">{t("review.rule.noTargets")}</p><Button onClick={() => onRestore(rule)}>{t("review.assignTargets")}</Button></div>}
      {plan.hosts.map(h => <div key={h.host_id} className="rounded-xl border border-slate-200 p-3">
        <div className="flex flex-wrap justify-between gap-2 text-sm"><strong>{h.host_name}</strong><span className={reviewActionClass(h.action)}>{t(`review.actions.${h.action}`)}</span></div>
        {h.message && <p className={`mt-2 break-words text-sm ${deployMessageClass(h.message)}`}>{ts(h.message)}</p>}
        {h.can_remove && <WriteLock permission="policy.deploy"><Button className="mt-3" variant="danger" disabled={busy || loading || !canDeploy} onClick={() => act(h, "remove")}>{t("review.removeFromHost")}</Button></WriteLock>}
        {guarded_change.visible && mode === "preview" && h.changes.length > 0 && h.action !== "disabled" && h.action !== "retained" && <GuardedDeployButton ruleId={rule.id} hostId={h.host_id} hostName={h.host_name} disabled={busy || loading || !canDeploy} initialComment={comment} />}
        {h.can_retry_rollback && <WriteLock permission="policy.deploy"><Button className="mt-3" variant="secondary" disabled={busy || loading || !canDeploy} onClick={() => act(h, "rollback")}>{t("review.retryRollback")}</Button></WriteLock>}
        {(h.action === "disabled" || (h.action === "retained" && !h.can_remove && !h.can_retry_rollback)) && <p className="mt-2 text-sm text-slate-500">{t("review.actionsRequireHost")} <Link className="text-sky-700 underline" href={`/hosts/${h.host_id}`}>{t("review.viewHost")}</Link></p>}
        {h.changes.length > 0 && h.action !== "disabled" && <table className="mt-3 w-full table-fixed text-left text-xs"><thead><tr className="text-slate-400"><th className="w-1/3">{t("review.colField")}</th><th>{t("review.colBefore")}</th><th>{t("review.colDraft")}</th></tr></thead><tbody>
          {h.changes.map(c => <tr key={c.field} className="border-t border-slate-100"><td className="break-words py-2 pr-2">{fieldLabel(c.field)}</td><td className="break-words pr-2 text-slate-500">{cell(c.field, c.before) || "—"}</td><td className="break-words text-blue-800">{cell(c.field, c.after) || "—"}</td></tr>)}
        </tbody></table>}
      </div>)}
      {!plan.can_deploy && !plan.deploy_blocks?.length && !liveDiffers && plan.hosts.length > 0 && plan.hosts.every(h => h.action === "unchanged") && <p className="rounded-lg bg-emerald-50 p-3 text-sm text-emerald-800">{t("review.allInSync")}</p>}
      {guardedBox && <>{commentField}<GuardedDeployAll ruleId={rule.id} hosts={guardedHosts} disabled={busy || loading || !canDeploy} comment={comment} commentRequired={commentRequired} onStarted={onChanged} /></>}
      {guardedBox && managementHint}
      {plan.can_deploy && <div className="space-y-2">{!guardedBox && commentField}<WriteLock permission="policy.deploy"><Button disabled={busy || loading || guardPending(guard) || (commentRequired && !comment.trim()) || !canDeploy} onClick={push} loading={busy}>{busy ? t(needsApproval ? "approvals.requesting" : "review.pushing") : t(needsApproval ? "approvals.requestButton" : guarded_change.visible && guardedHosts.length > 0 ? "guarded_change.guarded.deployWithout" : "review.deployNow")}</Button></WriteLock><p className="flex items-center gap-1.5 text-xs text-slate-500">{t(needsApproval ? "approvals.pushShort" : "review.pushShort")}<InfoTip text={t("review.pushInfo")} size={13} /></p></div>}
    </div>}
    {mode === "history" && !loading && draftPlan && <section className="mb-4 space-y-2" aria-label={t("review.rule.draftVsDeployed")}>
      <p className="text-sm font-medium text-slate-700">{t("review.rule.draftVsDeployed")}</p>
      {draftPlan.hosts.every((h) => h.changes.length === 0 || h.action === "disabled")
        ? <p className="rounded-lg bg-emerald-50 p-3 text-sm text-emerald-800">{t(draftPlan.hosts.length === 0 ? "review.rule.noTargets" : "review.rule.draftEqualsDeployed")}</p>
        : draftPlan.hosts.filter((h) => h.changes.length > 0 && h.action !== "disabled").map((h) => <div key={h.host_id} className="rounded-xl border border-slate-200 p-3">
            <div className="flex flex-wrap justify-between gap-2 text-sm"><strong>{h.host_name}</strong><span className={reviewActionClass(h.action)}>{t(`review.actions.${h.action}`)}</span></div>
            <table className="mt-2 w-full table-fixed text-left text-xs"><thead><tr className="text-slate-400"><th className="w-1/3">{t("review.colField")}</th><th>{t("review.colDeployed")}</th><th>{t("review.colDraft")}</th></tr></thead><tbody>
              {h.changes.map((c) => <tr key={c.field} className="border-t border-slate-100"><td className="break-words py-2 pr-2">{fieldLabel(c.field)}</td><td className="break-words pr-2 text-slate-500">{cell(c.field, c.before) || "—"}</td><td className="break-words text-blue-800">{cell(c.field, c.after) || "—"}</td></tr>)}
            </tbody></table>
          </div>)}
    </section>}
    {mode === "history" && !loading && events && <section className="mb-4 space-y-2" aria-label={t("review.rule.auditTitle")}>
      <p className="flex flex-wrap items-center justify-between gap-2 text-sm font-medium text-slate-700">{t("review.rule.auditTitle")}<Link className="text-xs font-normal text-sky-700 underline" href="/audit">{t("review.rule.auditAll")}</Link></p>
      {events.length === 0 ? <p className="text-sm text-slate-500">{t("review.rule.auditNone")}</p> : <ul className="divide-y divide-slate-100 rounded-xl border border-slate-200 text-sm">
        {events.map((op) => <li key={op.correlation_id} className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1 px-3 py-2">
          <span><strong className="font-medium">{t(`audit.action.${op.action}`) === `audit.action.${op.action}` ? op.action : t(`audit.action.${op.action}`)}</strong>{op.comment ? <span className="text-slate-500"> · “{op.comment}”</span> : null}</span>
          <span className="text-xs text-slate-500">{op.actor} · {new Date(op.started_at).toLocaleString(locale)} · {t(`audit.status.${op.result}`) === `audit.status.${op.result}` ? op.result : t(`audit.status.${op.result}`)}</span>
        </li>)}
      </ul>}
    </section>}
    {mode === "history" && !loading && <div className="space-y-3">
      <p className="flex items-center gap-1.5 text-sm font-medium text-slate-700">{t("review.historyTitle")}<InfoTip text={t("review.historyHintGroups")} /></p>
      {revisions.length === 0 && <p className="py-3 text-sm text-slate-500">{t("review.rule.noHistory")}</p>}
      {revisions.map((r, i) => <div key={r.id} className="rounded-xl border border-slate-200 p-3 text-sm">
        <div className="flex justify-between gap-2"><strong>{t("review.version", { n: revisions.length - i })}</strong><span className="text-slate-500">{new Date(r.created_at).toLocaleString(locale)}</span></div>
        <p className="mt-1 text-slate-500">{ts(r.note)}</p>
        <p className="my-2 break-words">{r.snapshot.description} · {r.snapshot.action} · {r.snapshot.source_net} → {r.snapshot.destination_net}{r.snapshot.destination_port ? `:${r.snapshot.destination_port}` : ""}</p>
        <Button variant="ghost" disabled={rule.deployments.some(d => ["pending", "revert_failed"].includes(d.status))} onClick={() => onRestore(r.snapshot)}>{t("review.adoptAsDraft")}</Button>
      </div>)}
    </div>}
  </Modal>;
}
