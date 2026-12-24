"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import { BaselineFixDialog } from "@/components/baselines/BaselineFixDialog";
import { BaselineSections, FixSelection } from "@/components/baselines/BaselineSections";
import { BaselinesFrame } from "@/components/baselines/BaselinesFrame";
import { LevelBadge, StateBadge, useWhen } from "@/components/baselines/BaselineBits";
import { SetBaselineDialog } from "@/components/baselines/SetBaselineDialog";
import { useLanguage } from "@/components/LanguageProvider";
import { NetworkBatchModal } from "@/components/network/NetworkBatchModal";
import { RestoreWizard } from "@/components/RestoreWizard";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Loading } from "@/components/ui/Loading";
import { Modal } from "@/components/ui/Modal";
import { ScrollCard } from "@/components/ui/ScrollCard";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { permissionLabel } from "@/lib/permissionLabel";
import { Tooltip } from "@/components/ui/Tooltip";
import { Table, TBody, TD, TH, THead, TRow } from "@/components/ui/Table";
import { ageText } from "@/components/network/DnsBits";
import { api } from "@/lib/api";
import { BaselineDetail, BaselineDiff, deviatingSections, FixPlan, OBJECT_PAGE, snapshotTime, splitSelection } from "@/lib/baselines";
import type { BatchRequest } from "@/lib/networkBatch";

/**
 * One firewall's baseline (1.47, A-5): the baseline and its actions, the areas that differ from it, and the earlier baselines. Three blocks, nothing else. The
 * differences are worked out on request from the stored backups (a firewall is never asked). What an account may not use is locked with the reason; what it may
 * not read is not requested at all.
 */
export default function BaselineHostPage() {
  const { t } = useLanguage();
  const { hostId } = useParams<{ hostId: string }>();
  const [name, setName] = useState<string | undefined>();
  return (
    <BaselinesFrame back={{ href: "/baselines", label: t("baselines.back") }} title={name}>
      {(allowed) => <HostBaseline hostId={hostId} allowed={allowed} onName={setName} />}
    </BaselinesFrame>
  );
}

function HostBaseline({ hostId, allowed, onName }: { hostId: string; allowed: boolean; onName: (name: string) => void }) {
  const { t, errorMessage } = useLanguage();
  const when = useWhen();
  const lackBaseline = useMissingPermission("backups.baseline");
  const lackPrepare = useMissingPermission("hosts.prepare");
  const lackDeploy = useMissingPermission("policy.deploy");
  const [detail, setDetail] = useState<BaselineDetail | null>(null);
  const [diff, setDiff] = useState<BaselineDiff | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [diffError, setDiffError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [dialog, setDialog] = useState<null | "set" | "choose" | "end" | "restore" | "fix">(null);
  const [plan, setPlan] = useState<FixPlan | null>(null);
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const [fixIds, setFixIds] = useState<string[]>([]);               // the objects of the open dialog: the plan is read again after a fix, the dialog keeps its own
  const [dnsBatch, setDnsBatch] = useState<BatchRequest | null>(null);

  const load = useCallback(async () => {
    try {
      const d = await api.getHostBaseline(hostId);
      setDetail(d); setError(null); onName(d.name);
      if (d.baseline) {
        setDiffError(null);
        api.getHostBaselineDiff(hostId).then(setDiff).catch((e) => { setDiff(null); setDiffError(errorMessage(e, "baselines.sections.failed")); });
        // What can be fixed (A-12): read from the stored backups, no firewall is asked; a failure only means there is nothing to offer.
        api.getBaselineFixPlan(hostId).then((p) => { setPlan(p); setSelected(new Set()); }).catch(() => setPlan(null));
      } else {
        setDiff(null); setPlan(null);
      }
    } catch (e) {
      setError(errorMessage(e, "baselines.loadFailed"));
    }
  }, [hostId, errorMessage, onName]);

  useEffect(() => { if (allowed) load(); }, [allowed, load]);

  async function compareNow() {
    setBusy(true); setActionError(null);
    try { await api.compareHostBaseline(hostId); await load(); } catch (e) { setActionError(errorMessage(e, "baselines.compareFailed")); } finally { setBusy(false); }
  }
  // RV18b U1: "Compare now" only looks at the newest STORED backup, so a change made on the firewall after it is not seen. This takes a fresh backup first (the same route and
  // right as "Back up now" on the host page); when the backup fails nothing is compared, and the old stored comparison stays on screen.
  async function backupAndCompare() {
    setBusy(true); setActionError(null);
    try {
      try { await api.triggerHostBackup(hostId); } catch (e) { setActionError(errorMessage(e, "baselines.backupCompareFailed")); return; }
      try { await api.compareHostBaseline(hostId); await load(); } catch (e) { setActionError(errorMessage(e, "baselines.compareFailed")); }
    } finally { setBusy(false); }
  }
  // RV21a: the comparison on the page is the one from BEFORE the fix; with the change kept it is made again from a fresh backup (what "Back up and compare" does), so the old
  // deviation does not stay on screen. Whoever may not back up (or when the backup fails) keeps the old picture: the confirmation itself went through.
  async function compareAfterFix() {
    try { await api.triggerHostBackup(hostId); await api.compareHostBaseline(hostId); } catch { /* the confirmation stands; "Back up and compare" is still there */ }
    await load();
  }
  async function confirmFix(fixId: string) {
    setBusy(true); setActionError(null);
    try { await api.confirmBaselineFix(hostId, fixId); await compareAfterFix(); } catch (e) { setActionError(errorMessage(e, "baselines.fix.confirmFailed")); } finally { setBusy(false); }
  }
  async function endBaseline() {
    setBusy(true); setActionError(null);
    try { await api.endHostBaseline(hostId); setDialog(null); await load(); } catch (e) { setActionError(errorMessage(e, "baselines.end.failed")); } finally { setBusy(false); }
  }

  const toggle = (id: string) => setSelected((cur) => { const next = new Set(cur); if (next.has(id)) next.delete(id); else next.add(id); return next; });
  async function openDns(ids: string[]) {
    setBusy(true); setActionError(null);
    try { setDnsBatch(await api.baselineFixNetworkBatch(hostId, ids)); } catch (e) { setActionError(errorMessage(e, "baselines.fix.dnsFailed")); } finally { setBusy(false); }
  }

  if (error) return <div><p role="alert" className="text-sm text-[rgb(var(--tone-danger-text))]">{error}</p><Button variant="ghost" onClick={load}>{t("baselines.retry")}</Button></div>;
  if (!detail) return <Card className="p-6"><Loading>{t("baselines.loading")}</Loading></Card>;

  const { baseline, state } = detail;
  const deviating = state.state === "drift" || state.state === "baseline_integrity";
  const areas = deviatingSections(state.sections).length;
  const lockText = t("baselines.lock.baseline", { name: permissionLabel(t, "backups.baseline") });
  const compareLockText = t("baselines.lock.compare", { name: permissionLabel(t, "backups.baseline") });
  const backupCompareLockText = t("baselines.lock.backupCompare", { name: permissionLabel(t, "hosts.prepare") });
  const prepareName = permissionLabel(t, "hosts.prepare");
  const lackFix = lackBaseline ?? lackDeploy;
  // the rights are named as the roles page and the lock line name them (one right, one name; RV7 B4)
  const fixText = t("baselines.lock.fix", { baseline: permissionLabel(t, "backups.baseline"), deploy: permissionLabel(t, "policy.deploy") });
  const fixLock = lackFix ? fixText : null;
  const fixSelection: FixSelection = { plan, selected, onToggle: toggle, lockText: fixLock };
  const chosen = splitSelection(plan, selected);
  const offered = (plan?.actions.length ?? 0) + (plan?.network_actions.length ?? 0);

  return (
    <div className="space-y-4">
      <Card className="p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="flex items-center gap-2 text-lg font-semibold text-slate-900">{t("baselines.card.baseline")} <StateBadge state={baseline ? state.state : "no_baseline"} /></h2>
          <div className="flex flex-wrap items-center gap-2">
            {baseline ? (
              <>
                <PermissionLock missing={lackBaseline} text={lockText}><Button onClick={() => setDialog("set")} disabled={!!lackBaseline || busy}>{t("baselines.action.set")}</Button></PermissionLock>
                <PermissionLock missing={lackBaseline} text={lockText}><Button variant="outline" onClick={() => setDialog("choose")} disabled={!!lackBaseline || busy}>{t("baselines.action.other")}</Button></PermissionLock>
                <PermissionLock missing={lackBaseline} text={compareLockText}><Button variant="outline" onClick={compareNow} loading={busy} disabled={!!lackBaseline || busy}>{t("baselines.action.compare")}</Button></PermissionLock>
                <PermissionLock missing={lackBaseline ?? lackPrepare} text={lackBaseline ? compareLockText : backupCompareLockText}><Button variant="outline" onClick={backupAndCompare} disabled={!!lackBaseline || !!lackPrepare || busy}>{t("baselines.action.backupCompare")}</Button></PermissionLock>
                <PermissionLock missing={lackBaseline} text={lockText}><Button variant="dangerSubtle" onClick={() => setDialog("end")} disabled={!!lackBaseline || busy}>{t("baselines.action.end")}</Button></PermissionLock>
                <PermissionLock missing={lackPrepare} text={t("baselines.lock.restore", { name: prepareName })}><Button variant="outline" onClick={() => setDialog("restore")} disabled={!!lackPrepare}>{t("baselines.action.restore")}</Button></PermissionLock>
              </>
            ) : (
              <PermissionLock missing={lackBaseline} text={lockText}><Button onClick={() => setDialog("set")} disabled={!!lackBaseline}>{t("baselines.action.setFirst")}</Button></PermissionLock>
            )}
          </div>
        </div>
        {actionError && <p role="alert" className="mt-2 text-sm text-[rgb(var(--tone-danger-text))]">{actionError}</p>}
        {baseline ? (
          <dl className="mt-3 grid gap-x-6 gap-y-2 text-sm sm:grid-cols-2">
            <div><dt className="text-xs uppercase tracking-wide text-slate-500">{t("baselines.card.backup")}</dt><dd className="break-all font-mono text-xs text-slate-900">{baseline.snapshot_id}</dd></div>
            <div><dt className="text-xs uppercase tracking-wide text-slate-500">{t("baselines.history.approvedAt")}</dt><dd className="text-slate-700">{t("baselines.card.approved", { name: baseline.approved_by, time: when(baseline.approved_at) })}</dd></div>
            <div><dt className="text-xs uppercase tracking-wide text-slate-500">{t("baselines.card.note")}</dt><dd className="break-words text-slate-700">{baseline.note ?? t("baselines.card.noNote")}</dd></div>
            <div><dt className="text-xs uppercase tracking-wide text-slate-500">{t("baselines.card.hash")}</dt><dd className="break-all font-mono text-xs text-slate-700">{baseline.sha256}</dd></div>
            <div><dt className="text-xs uppercase tracking-wide text-slate-500">{t("baselines.table.compared")}</dt><dd className="text-slate-700">{state.compared_at ? t("baselines.card.compared", { time: when(state.compared_at), id: state.compared_snapshot_id ?? "" }) : t("baselines.card.comparedNever")}</dd></div>
          </dl>
        ) : <p className="mt-3 text-sm text-slate-600">{t("baselines.card.none")}</p>}
        {baseline && state.state !== "clean" && state.state !== "drift" && <p className="mt-3 text-sm text-slate-600">{t(`baselines.stateHint.${state.state}`)}</p>}
        {baseline && <p className="mt-2 text-xs text-slate-500">{t("baselines.card.alarmLevel", { level: t(`baselines.level.${detail.alarm_level}`) })}</p>}
        {baseline && dialog === null && <p className="mt-1 text-xs text-slate-500">{t("baselines.restoreHint")}</p>}
      </Card>

      {baseline && plan && (plan.pending?.length ?? 0) > 0 && (
        <div className="rounded-2xl border border-amber-300 bg-amber-50 p-4 shadow-sm" data-testid="pending-confirmation">
          <h2 className="mb-2 text-lg font-semibold text-amber-900">{t("baselines.pending.title")}</h2>
          <p className="mb-2 text-sm text-amber-900">{t("baselines.pending.body")}</p>
          <ul className="space-y-2">
            {plan.pending!.map((p) => (
              <li key={`${p.kind}-${p.object_id}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-slate-800">
                <Badge tone="neutral">{t(`baselines.fix.kind.${p.kind}`)}</Badge>
                <span className="break-words font-medium">{p.title}</span>
                <span className="text-xs text-slate-600">{t("baselines.pending.until", { time: when(p.deadline) })}</span>
                {p.fix_id
                  ? <PermissionLock missing={lackFix} text={fixText}><Button variant="outline" onClick={() => confirmFix(p.fix_id!)} disabled={!!lackFix || busy}>{t("baselines.fix.confirm")}</Button></PermissionLock>
                  : <Link href={OBJECT_PAGE[p.kind] ?? "/rules"} className="text-brand-700 underline">{t("baselines.pending.open")}</Link>}
              </li>
            ))}
          </ul>
        </div>
      )}

      {baseline && (
        <Card className="p-4">
          <h2 className="mb-3 flex items-center gap-2 text-lg font-semibold text-slate-900">
            {t("baselines.sections.title")} {state.severity && state.state === "drift" && <LevelBadge level={state.severity} />}
          </h2>
          {diffError && <p role="alert" className="text-sm text-[rgb(var(--tone-danger-text))]">{diffError}</p>}
          {!diff && !diffError && <Loading>{t("baselines.sections.loading")}</Loading>}
          {diff && (
            <>
              <p className="mb-3 text-xs text-slate-500">{t("baselines.sections.comparedWith", { time: when(snapshotTime(diff.snapshot_id)) || diff.snapshot_id, age: ageText(t, snapshotTime(diff.snapshot_id), Date.now()) })}</p>
              {plan && (offered > 0 || plan.other > 0) && (
                <div className="mb-3 flex flex-wrap items-center gap-3 rounded-lg border border-slate-200 bg-slate-50 p-3 text-sm" data-testid="fix-bar">
                  {offered > 0 || plan.other === 0
                    ? <span className="text-slate-700">{offered > 0 ? t("baselines.fix.offered", { count: offered }) : t("baselines.fix.noneOffered")}</span>
                    : <span className="text-slate-700">{t("baselines.fix.otherOnly", { count: plan.other })}</span>}
                  {offered > 0 && plan.other > 0 && <span className="text-xs text-slate-500">{t("baselines.fix.otherHint", { count: plan.other })}</span>}
                  {offered > 0 && (
                    <span className="ml-auto flex flex-wrap items-center gap-2">
                      <span className="text-xs text-slate-600">{t("baselines.fix.chosen", { count: chosen.objects.length + chosen.dns.length })}</span>
                      <PermissionLock missing={lackFix} text={fixText}>
                        {/* a grey button says why: the chosen rows may be DNS rows, which have their own button (RV21b F-11) */}
                        <Tooltip content={!lackFix && chosen.objects.length === 0 ? t(chosen.dns.length > 0 ? "baselines.fix.openWhyDns" : "baselines.fix.openWhyNone") : null} focusable={!lackFix && chosen.objects.length === 0}>
                          <Button onClick={() => { setFixIds(chosen.objects); setDialog("fix"); }} disabled={!!lackFix || chosen.objects.length === 0 || busy}>{t("baselines.fix.open")}</Button>
                        </Tooltip>
                      </PermissionLock>
                      <PermissionLock missing={lackPrepare} text={t("baselines.lock.dns", { name: prepareName })}>
                        <Tooltip content={!lackPrepare && chosen.dns.length === 0 ? t(chosen.objects.length > 0 ? "baselines.fix.openDnsWhyObjects" : "baselines.fix.openDnsWhyNone") : null} focusable={!lackPrepare && chosen.dns.length === 0}>
                          <Button variant="outline" onClick={() => openDns(chosen.dns)} disabled={!!lackPrepare || chosen.dns.length === 0 || busy}>{t("baselines.fix.openDns")}</Button>
                        </Tooltip>
                      </PermissionLock>
                    </span>
                  )}
                </div>
              )}
              <BaselineSections diff={diff} stored={state.sections} partnerName={state.partner_name} fix={plan ? fixSelection : undefined} />
              {diff.unknown.length > 0 && <p className="mt-3 text-xs text-slate-500">{t("baselines.sections.unknown", { count: diff.unknown.length })}</p>}
            </>
          )}
        </Card>
      )}

      {detail.history.length > 0 && (
        <div>
          <h2 className="mb-3 text-lg font-semibold text-slate-900">{t("baselines.history.cardTitle")}</h2>
          <ScrollCard>
            <Table className="min-w-[36rem]">
              <THead><tr><TH>{t("baselines.history.approvedAt")}</TH><TH>{t("baselines.history.approvedBy")}</TH><TH>{t("baselines.history.note")}</TH><TH>{t("baselines.history.ended")}</TH></tr></THead>
              <TBody>
                {detail.history.map((h) => (
                  <TRow key={h.id}>
                    <TD className="whitespace-nowrap">{when(h.approved_at)}</TD>
                    <TD>{h.approved_by}</TD>
                    <TD className="break-words text-slate-600">{h.note ?? ""}</TD>
                    <TD>{h.active ? <Badge tone="success">{t("baselines.history.active")}</Badge> : t("baselines.history.endedBy", { time: when(h.deactivated_at), name: h.deactivated_by ?? "" })}</TD>
                  </TRow>
                ))}
              </TBody>
            </Table>
          </ScrollCard>
        </div>
      )}

      {(dialog === "set" || dialog === "choose") && (
        <SetBaselineDialog
          hostId={hostId} hostName={detail.name} current={baseline} deviating={deviating} deviatingAreas={areas} choose={dialog === "choose" || !baseline}
          onClose={() => setDialog(null)} onDone={() => { setDialog(null); load(); }}
        />
      )}
      {dialog === "end" && (
        <Modal title={t("baselines.end.title", { name: detail.name })} onClose={() => setDialog(null)}>
          <p className="mb-5 text-sm text-slate-700">{t("baselines.end.body")}</p>
          {actionError && <p role="alert" className="mb-3 text-sm text-[rgb(var(--tone-danger-text))]">{actionError}</p>}
          <div className="flex flex-wrap justify-end gap-2">
            <Button variant="ghost" onClick={() => setDialog(null)}>{t("baselines.set.cancel")}</Button>
            <Button variant="danger" onClick={endBaseline} loading={busy}>{t("baselines.end.confirm")}</Button>
          </div>
        </Modal>
      )}
      {dialog === "fix" && fixIds.length > 0 && (
        <BaselineFixDialog hostId={hostId} hostName={detail.name} actionIds={fixIds} onClose={() => setDialog(null)} onDone={() => load()} onConfirmed={() => void compareAfterFix()} />
      )}
      {dnsBatch && (
        <NetworkBatchModal hostId={hostId} hostName={detail.name} request={dnsBatch} banner={t("baselines.fix.dnsBanner")} onClose={() => setDnsBatch(null)} onDone={() => void compareAfterFix()} />
      )}
      {dialog === "restore" && baseline && (
        <RestoreWizard hostId={hostId} hostName={detail.name} backupId={baseline.snapshot_id} onClose={() => setDialog(null)} onChanged={() => {}} />
      )}
    </div>
  );
}
