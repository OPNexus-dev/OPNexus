"use client";

import { formatDateTime } from "@/lib/format";
import { useConfirm } from "@/components/ui/Confirm";
import { ApprovalBadge, useApproval } from "@/components/ApprovalRequestDialog";
import { withManagementAck } from "@/lib/managementAck";
import { ManagementGuardHint, ManagementGuardState, NO_GUARD, guardAcknowledged, guardPending } from "@/components/ManagementGuardHint";
import { api, Npt, NptCreate, NptEvent, NptFinding, NptPreview, NptRevision, NptTargetCheck } from "@/lib/api";
import { InfoTip } from "@/components/ui/Tooltip";
import { Button } from "@/components/ui/Button";
import { useCan } from "@/lib/usePermissions";
import { WriteLock } from "@/components/ui/WriteLock";
import { Modal } from "@/components/ui/Modal";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { deployToast } from "@/lib/deployOutcome";
import { useToast } from "@/components/ui/Toast";
import { useLanguage } from "@/components/LanguageProvider";
import Link from "next/link";
import { useCallback, useEffect, useState } from "react";

import { Loading } from "@/components/ui/Loading";
import { reviewValue } from "@/lib/reviewValue";
import { deployMessageClass } from "@/lib/deployMessage";
function display(value: unknown): string { return value == null || value === "" ? "—" : typeof value === "object" ? JSON.stringify(value) : String(value); }
const KNOWN_EVENTS = new Set(["deploy.pending", "deploy.success", "deploy.error", "confirm.success", "rollback.reverted", "rollback.removed", "rollback.revert_failed"]);

/** What the person sees of one NPTv6 rule before it is rolled out: the preview, the read-only check of each target and the management-path hint. */
export function NptReview({ rule, mode, onClose, onDeployed, onRestore, onChanged }: {
  rule: Npt; mode: "preview" | "history"; onClose: () => void;
  onDeployed: () => void; onChanged: () => void; onRestore: (snapshot: NptCreate) => void;
}) {
  const [plan, setPlan] = useState<NptPreview | null>(null);
  const [targets, setTargets] = useState<NptTargetCheck | null>(null);
  const [revisions, setRevisions] = useState<NptRevision[]>([]);
  const [events, setEvents] = useState<NptEvent[] | null>(null);
  const [eventsFailed, setEventsFailed] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [reload, setReload] = useState(0);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [guard, setGuard] = useState<ManagementGuardState>(NO_GUARD);
  const onGuard = useCallback((state: ManagementGuardState) => setGuard(state), []);
  const toast = useToast();
  const { t, ts, errorMessage, locale } = useLanguage();
  const confirmAction = useConfirm();
  const approval = useApproval({ onAsk: () => setBusy(false) });
  const canDeploy = useCan("policy.deploy");
  const lacksDeploy = useMissingPermission("policy.deploy");
  const needsApproval = approval.requires(plan?.hosts.filter((h) => h.action !== "disabled").map((h) => h.host_id), "policy");
  const fieldLabel = (field: string) => (`fields.${field}` !== t(`fields.${field}`) ? t(`fields.${field}`) : field);
  // The findings come as codes with parameters; the text of a preview finding is nat.npt.preview.<code>, that of a target check network.blocks|warnings.<code>.
  // "1"/"0" of the switches read as Yes/No, the action as what happens on this firewall (the shared "Create new" next to a host name left open what is created).
  const valueText = (field: string, v: unknown) => reviewValue(t, field, v, display(v));
  const eventText = (e: NptEvent) => {
    const key = `nat.npt.event.${e.action}.${e.status}`;
    const params = { host: e.host_name ?? "?" };
    return KNOWN_EVENTS.has(`${e.action}.${e.status}`) ? t(key, params) : t("nat.npt.event.other", { ...params, action: e.action, status: e.status });
  };
  const actionText = (action: string) => (action === "create" || action === "update" ? t(`nat.npt.action.${action}`) : t(`review.actions.${action}`));
  const previewText = (w: NptFinding) => t(`nat.npt.preview.${w.code}`, (w.params ?? {}) as Record<string, string | number>);
  const checkText = (kind: "blocks" | "warnings", w: NptFinding) => t(`network.${kind}.${w.code}`, (w.params ?? {}) as Record<string, string | number>);
  useEffect(() => {
    let active = true;
    setLoading(true);
    async function load() {
      try {
        if (mode === "preview") {
          const data = await api.previewNpt(rule.id);
          if (active) setPlan(data);
          // Read-only look at the targets (does the firewall have NPTv6, does it only receive the HA sync item "NAT"); a failure shows nothing.
          api.nptTargetCheck(rule.id).then((c) => { if (active) setTargets(c); }).catch(() => { if (active) setTargets(null); });
        } else {
          const data = await api.nptRevisions(rule.id); if (active) setRevisions(data);
          api.nptEvents(rule.id).then((e) => { if (active) { setEvents(e); setEventsFailed(false); } }).catch(() => { if (active) setEventsFailed(true); });
        }
      } catch (e) { if (active) setError(errorMessage(e, "review.loadFailed")); }
      finally { if (active) setLoading(false); }
    }
    load();
    return () => { active = false; };
  }, [rule.id, mode, reload, errorMessage]);
  const blocked = (targets?.hosts ?? []).some((h) => h.blocks.length > 0);
  async function push() {
    if (!plan) return;
    setBusy(true); setError(null);
    try {
      // The translation changes the source address of outgoing packets of the prefix: one that covers the firewall's own address takes the management traffic away (R12).
      const out = await approval.guard(() => withManagementAck((ack) => api.deployNpt(rule.id, plan.token, ack || guardAcknowledged(guard)), (hosts) => confirmAction(t("rules.management.askAnywayNat", { hosts }), { danger: true })));
      if (out.pending) return;
      const done = out.value;
      if (done.declined) return;
      deployToast(toast, t, t("review.rule.deployed", { name: rule.description }), done.value); onDeployed();
    }
    catch (e) { setError(errorMessage(e, "review.pushFailed")); setPlan(null); onChanged(); }
    finally { setBusy(false); }
  }
  async function act(host: NptPreview["hosts"][number], action: "remove" | "rollback") {
    if (!plan) return;
    const question = action === "remove"
      ? t("review.rule.removeConfirm", { name: rule.description, host: host.host_name })
      : t("review.rule.rollbackConfirm", { host: host.host_name });
    if (!(await confirmAction(question))) return;
    setBusy(true); setError(null); setNotice(null);
    try {
      if (action === "remove") { const out = await approval.guard(() => api.removeNptPreviousTarget(rule.id, host.host_id, plan.token)); if (out.pending) return; }
      else await api.retryNptRollback(rule.id, host.host_id, plan.token);
      setNotice(action === "remove" ? t("review.rule.removed", { host: host.host_name }) : t("review.rollbackDone", { host: host.host_name }));
    } catch (e) { setError(errorMessage(e, "review.actionFailed")); }
    finally { setBusy(false); setPlan(null); setReload(n => n + 1); onChanged(); }
  }
  return <Modal title={mode === "preview" ? t("review.previewTitle") : t("review.rule.historyTitle")} onClose={() => { if (!busy) onClose(); }}>
    <p className="mb-4 font-medium text-slate-700">{rule.description}</p>
    <ApprovalBadge kind="npt" id={rule.id} hint className="-mt-2 mb-4" />
    {loading && <Loading className="py-4">{t("common.loading")}</Loading>}
    {error && <p role="alert" className="mb-4 rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
    {notice && <p role="status" className="mb-4 rounded-lg bg-emerald-50 p-3 text-sm text-emerald-800">{notice}</p>}
    {!loading && <Button variant="ghost" disabled={busy} onClick={() => { setError(null); setPlan(null); setTargets(null); setReload(n => n + 1); }}>{t("review.reload")}</Button>}
    {plan && <div className="space-y-4">
      <p className="text-sm text-slate-500">{t("nat.npt.preview.basis")}</p>
      {plan.warnings.map(w => <p key={w.code} className="rounded-lg bg-flame-50 p-3 text-sm text-flame-800">{previewText(w)}</p>)}
      {plan.hosts.length === 0 && <div className="space-y-2"><p className="text-sm text-slate-500">{t("review.rule.noTargets")}</p><Button onClick={() => onRestore(rule)}>{t("review.assignTargets")}</Button></div>}
      {plan.hosts.map(h => {
        const check = targets?.hosts.find((c) => c.host_id === h.host_id);
        return <div key={h.host_id} className="rounded-xl border border-slate-200 p-3">
          <div className="flex flex-wrap justify-between gap-2 text-sm"><strong>{h.host_name}</strong><span className="text-sky-700">{actionText(h.action)}</span></div>
          {h.message && <p className={`mt-2 break-words text-sm ${deployMessageClass(h.message)}`}>{ts(h.message)}</p>}
          {check?.blocks.map((b) => <p key={b.code} role="alert" className="mt-2 rounded-lg bg-red-50 p-2 text-sm text-red-700">{checkText("blocks", b)}</p>)}
          {check?.warnings.map((w) => <p key={w.code} className="mt-2 rounded-lg bg-flame-50 p-2 text-sm text-flame-800">{checkText("warnings", w)}</p>)}
          {h.can_remove && <WriteLock permission="policy.deploy"><Button className="mt-3" variant="danger" disabled={busy || loading || !canDeploy} onClick={() => act(h, "remove")}>{t("review.removeFromHost")}</Button></WriteLock>}
          {h.can_retry_rollback && <WriteLock permission="policy.deploy"><Button className="mt-3" variant="secondary" disabled={busy || loading || !canDeploy} onClick={() => act(h, "rollback")}>{t("review.retryRollback")}</Button></WriteLock>}
          {(h.action === "disabled" || (h.action === "retained" && !h.can_remove && !h.can_retry_rollback)) && <p className="mt-2 text-sm text-slate-500">{t("review.actionsRequireHost")} <Link className="text-sky-700 underline" href={`/hosts/${h.host_id}`}>{t("review.viewHost")}</Link></p>}
          {h.changes.length > 0 && h.action !== "disabled" && <table className="mt-3 w-full table-fixed text-left text-xs"><thead><tr className="text-slate-400"><th className="w-1/3">{t("review.colField")}</th><th>{t("review.colBefore")}</th><th>{t("review.colDraft")}</th></tr></thead><tbody>
            {h.changes.map(c => <tr key={c.field} className="border-t border-slate-100"><td className="break-words py-2 pr-2">{fieldLabel(c.field)}</td><td className="break-words pr-2 text-slate-500">{valueText(c.field, c.before)}</td><td className="break-words text-blue-800">{valueText(c.field, c.after)}</td></tr>)}
          </tbody></table>}
        </div>;
      })}
      {!plan.can_deploy && plan.hosts.length > 0 && plan.hosts.every(h => h.action === "unchanged") && <p className="rounded-lg bg-emerald-50 p-3 text-sm text-emerald-800">{t("review.allInSync")}</p>}
      {plan.can_deploy && <ManagementGuardHint kind="nat" check={() => api.nptManagementCheck(rule.id)} checkKey={`${rule.id}:${plan.token}`} onChange={onGuard} />}
      {plan.can_deploy && <div className="space-y-2">
        <PermissionLock missing={lacksDeploy} text={t("nat.npt.lockDeploy")}>
          <Button disabled={busy || loading || blocked || !!lacksDeploy || guardPending(guard)} onClick={push} loading={busy}>{busy ? t(needsApproval ? "approvals.requesting" : "review.pushing") : t(needsApproval ? "approvals.requestButton" : "review.deployNow")}</Button>
        </PermissionLock>
        <p className="flex items-center gap-1.5 text-xs text-slate-500">{t(needsApproval ? "approvals.pushShort" : "review.pushShort")}<InfoTip text={t("review.pushInfo")} size={13} /></p>
      </div>}
    </div>}
    {mode === "history" && !loading && <div className="space-y-3">
      <div className="space-y-1" data-testid="npt-events">
        <p className="text-sm font-medium text-slate-700">{t("nat.npt.history.events")}</p>
        {eventsFailed && <p className="text-sm text-slate-500">{t("nat.npt.history.eventsFailed")}</p>}
        {events !== null && events.length === 0 && <p className="text-sm text-slate-500">{t("nat.npt.history.noEvents")}</p>}
        {(events ?? []).map((e) => <p key={e.id} className="flex flex-wrap justify-between gap-x-2 text-sm text-slate-600"><span>{eventText(e)} · {e.actor.startsWith("system:") ? t("nat.npt.event.byAuto") : e.actor}</span><span className="text-slate-500">{formatDateTime(e.created_at, locale)}</span></p>)}
      </div>
      <p className="flex items-center gap-1.5 text-sm font-medium text-slate-700">{t("review.historyTitle")}<InfoTip text={t("review.historyHintGroups")} /></p>
      {revisions.length === 0 && <p className="py-3 text-sm text-slate-500">{t("review.rule.noHistory")}</p>}
      {revisions.map((r, i) => <div key={r.id} className="rounded-xl border border-slate-200 p-3 text-sm">
        <div className="flex justify-between gap-2"><strong>{t("review.version", { n: revisions.length - i })}</strong><span className="text-slate-500">{formatDateTime(r.created_at, locale)}</span></div>
        <p className="mt-1 text-slate-500">{ts(r.note)}</p>
        <p className="my-2 break-words">{r.snapshot.description} · {r.snapshot.source_net} → {r.snapshot.destination_net || (r.snapshot.trackif ? t("nat.npt.trackShort", { interface: r.snapshot.trackif }) : t("nat.npt.interfaceAddress"))}</p>
        <Button variant="ghost" disabled={rule.deployments.some(d => ["pending", "revert_failed"].includes(d.status))} onClick={() => onRestore(r.snapshot)}>{t("review.adoptAsDraft")}</Button>
      </div>)}
    </div>}
  </Modal>;
}
