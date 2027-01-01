"use client";

// "Delete guarded" / "Remove guarded": an OPNexus rule taken off its firewalls through Guarded Change (basic protection or
// tests; rollback by the firewall itself). One row per firewall the rule is deployed to; the change is the delete of the UUID OPNexus
// knows there. "Delete guarded" runs all firewalls one after the other and deletes the rule in OPNexus after the last
// confirmation (the engine does that; a firewall that does not confirm stops the rest and the rule stays). "Remove" takes it
// off one firewall only and leaves the rule in OPNexus.
import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/Button";
import { Modal } from "@/components/ui/Modal";
import { Loading } from "@/components/ui/Loading";
import { useLanguage } from "@/components/LanguageProvider";
import { useApproval } from "@/components/ApprovalRequestDialog";
import { api, GuardedChangeChange, GuardedChangeLevel, GuardedChangeProfile, GuardedChangeStepWrite } from "@/lib/api";
import { LevelChoice, newKey, supportsBasic } from "./common";
import { StartedNotice } from "./StartedNotice";
import { newTestHref, setupHref } from "@/lib/guardedChangeSubpages";
import { usePermissions } from "@/lib/usePermissions";

type Host = { host_id: string; host_name: string };
type Row = Host & { loading: boolean; installed?: boolean; plugin: boolean; basic: boolean; busy: boolean; hybrid?: boolean; profile?: GuardedChangeProfile; change?: GuardedChangeChange; why?: string };
type RowState = "loading" | "ready" | "no_plugin" | "unusable" | "no_profile" | "plugin_old" | "hybrid" | "busy" | "gone";

/** What one firewall can do with the chosen protection. */
function rowState(r: Row, level: GuardedChangeLevel): RowState {
  if (r.loading) return "loading";
  if (r.hybrid) return "hybrid";
  if (!r.plugin) return r.installed ? "unusable" : "no_plugin";
  if (level === "full" && !r.profile) return "no_profile";
  if (level === "basic" && !r.basic) return "plugin_old";
  if (r.busy) return "busy";
  return r.change ? "ready" : "gone";
}

/** The rows of a rule that can be taken off by Guarded Change: deployed (success) on at least one firewall. */
export const guardedRemoveHosts = (deployments: { host_id: string; host_name: string; status: string }[]): Host[] =>
  deployments.filter(d => d.status === "success").map(d => ({ host_id: d.host_id, host_name: d.host_name }));

/** May this person start a guarded removal (the server checks the same rights)? Unknown rights count as yes. */
export function useMayGuardRemove(): boolean {
  const held = usePermissions();
  return !(held.loaded && held.known && !(held.permissions.has("guarded_change.operate") && held.permissions.has("policy.deploy")));
}

export function GuardedRemoveButton({ ruleId, ruleName, hosts, onChanged }: { ruleId: string; ruleName: string; hosts: Host[]; onChanged?: () => void }) {
  const { t } = useLanguage();
  const [open, setOpen] = useState(false);
  const held = usePermissions();
  if (hosts.length === 0) return null;
  if (held.loaded && held.known && !(held.permissions.has("guarded_change.operate") && held.permissions.has("policy.deploy"))) return null;
  return <>
    <Button variant="outline" onClick={() => setOpen(true)}>{t("guarded_change.guardedRemove.button")}</Button>
    {open && <GuardedRemoveDialog ruleId={ruleId} ruleName={ruleName} hosts={hosts} onClose={() => { setOpen(false); onChanged?.(); }} />}
  </>;
}

export function GuardedRemoveDialog({ ruleId, ruleName, hosts, onClose }: { ruleId: string; ruleName: string; hosts: Host[]; onClose: () => void }) {
  const { t, errorMessage } = useLanguage();
  const approval = useApproval();
  const key = useRef(newKey());
  const [rolloutStarted, setRolloutStarted] = useState<{ id: string; basic: boolean } | null>(null);
  const [rows, setRows] = useState<Row[]>(hosts.map(h => ({ ...h, loading: true, plugin: false, basic: false, busy: false })));
  const [chosen, setChosen] = useState<GuardedChangeLevel | null>(null);
  const [started, setStarted] = useState<Record<string, { id: string; basic: boolean }>>({});
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const ids = hosts.map(h => h.host_id).join();
  useEffect(() => {
    let live = true;
    api.guardedChangeProfiles().catch(() => [] as GuardedChangeProfile[]).then(async profiles => {
      const out = await Promise.all(hosts.map(async (h): Promise<Row> => {
        const mine = profiles.filter(p => p.host_id === h.host_id);
        const profile = mine.find(p => p.is_default) ?? (mine.length === 1 ? mine[0] : undefined);
        const cap = await api.guardedChangeCapability(h.host_id).catch(() => null);
        const base = { ...h, loading: false, installed: !!cap?.reachable, plugin: !!cap?.supported, basic: supportsBasic(cap), busy: false, profile, why: cap?.problems?.[0] };
        const r = await api.guardedChangeRuleRemovalChange(h.host_id, ruleId).catch(() => null);
        return { ...base, busy: !!r?.normal_deploy_open, hybrid: !!r?.unsupported, change: r?.change ?? undefined };
      }));
      if (live) setRows(out);
    });
    return () => { live = false; };
  }, [ruleId, ids]);
  const loading = rows.some(r => r.loading);
  const canBasic = rows.some(r => r.basic);
  const level: GuardedChangeLevel = chosen ?? (!loading && canBasic && !rows.some(r => r.profile) ? "basic" : "full");
  const basic = level === "basic";
  async function start(r: Row) {
    if (rowState(r, level) !== "ready") return;
    setBusy(r.host_id); setMsg(null);
    try {
      const protect = basic ? { level: "basic" as const } : { profile_id: r.profile!.id };
      const out = await approval.guard(() => api.guardedChangeStart(r.host_id, { ...protect, change: r.change!, request_key: key.current, source_rule_id: ruleId, source_rule_action: "remove" }));
      key.current = newKey();
      if (out.pending) { if (out.request) setMsg(t("guarded_change.approvalRequested")); return; }
      setStarted(s => ({ ...s, [r.host_id]: { id: out.value.id, basic } }));
    } catch (e) { setMsg(errorMessage(e, "guarded_change.startFailed")); } finally { setBusy(null); }
  }
  const ready = rows.filter(r => rowState(r, level) === "ready");
  const allReady = rows.length > 0 && ready.length === rows.length;
  async function deleteGuarded() {
    setBusy("all"); setMsg(null);
    try {
      const rollout = await api.guardedChangeRolloutStart({ name: t("guarded_change.guardedRemove.rolloutName", { rule: ruleName }).slice(0, 120), mode: "sequential", request_key: key.current, delete_rule_after: ruleId,
        steps: ready.map((r): GuardedChangeStepWrite => ({ ...(basic ? { level: "basic" as const, host_id: r.host_id } : { profile_id: r.profile!.id }),
          change: r.change!, source_rule_id: ruleId, source_rule_action: "remove" })) });
      key.current = newKey();
      setRolloutStarted({ id: rollout.id, basic });
    } catch (e) { setMsg(errorMessage(e, "guarded_change.startFailed")); } finally { setBusy(null); }
  }
  const label = (r: Row) => {
    const state = rowState(r, level);
    if (state === "ready") return basic ? t("guarded_change.guarded.hostReadyBasic") : t("guarded_change.guarded.hostReady", { profile: r.profile?.name ?? "" });
    return t(`guarded_change.guardedRemove.host_${state}`);
  };
  return <Modal title={t("guarded_change.guardedRemove.title")} onClose={() => { if (!busy) onClose(); }} wide>
    <div className="space-y-4">
      <p className="font-medium text-slate-700">{ruleName}</p>
      <p className="text-sm text-slate-600">{t(basic ? "guarded_change.basic.waiting" : "guarded_change.guardedRemove.intro")}</p>
      {canBasic && !rolloutStarted && <LevelChoice value={level} onChange={setChosen} />}
      <ul className="space-y-2">{rows.map(r => <li key={r.host_id} className="rounded-lg border border-slate-200 p-3 text-sm">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <strong>{r.host_name}</strong>
          <span className={rowState(r, level) === "ready" ? "text-emerald-800" : "text-slate-600"}>{rowState(r, level) === "loading" ? <Loading>{t("common.loading")}</Loading> : label(r)}
            {rowState(r, level) === "no_profile" && <> · <Link className="text-sky-700 underline" href={newTestHref(r.host_id)}>{t("guarded_change.basic.createTest")}</Link></>}
            {(rowState(r, level) === "no_plugin" || rowState(r, level) === "unusable") && <> · <Link className="text-sky-700 underline" href={setupHref(r.host_id)}>{t("guarded_change.hostAction.check")}</Link></>}</span>
        </div>
        {rowState(r, level) === "ready" && !started[r.host_id] && !rolloutStarted && <Button className="mt-2" variant="danger" loading={busy === r.host_id} disabled={busy !== null} onClick={() => start(r)}>{t("guarded_change.guardedRemove.start")}</Button>}
        {started[r.host_id] && <StartedNotice className="mt-2" opId={started[r.host_id].id} basic={started[r.host_id].basic} text={t("guarded_change.guardedRemove.started")} />}
      </li>)}</ul>
      {!rolloutStarted
        ? <div className="rounded-xl border border-red-200 bg-red-50 p-3">
            <p className="text-sm font-medium text-slate-800">{t("guarded_change.guardedRemove.deleteTitle")}</p>
            <p className="mt-1 text-xs text-slate-600">{t("guarded_change.guardedRemove.deleteHint")}</p>
            <Button className="mt-2" variant="danger" loading={busy === "all"} disabled={busy !== null || !allReady || Object.keys(started).length > 0} onClick={deleteGuarded}>
              {t(ready.length > 1 ? "guarded_change.guardedRemove.deleteStartMany" : "guarded_change.guardedRemove.deleteStart", { n: String(ready.length) })}</Button>
            {!allReady && !loading && <p className="mt-2 text-xs text-slate-600">{t("guarded_change.guardedRemove.deleteNotAll")}</p>}
          </div>
        : <StartedNotice rolloutId={rolloutStarted.id} basic={rolloutStarted.basic} text={t("guarded_change.guardedRemove.deleteStarted")} />}
      <p className="text-xs text-slate-600">{t("guarded_change.guardedRemove.after")}</p>
      {msg && <p role="status" className="text-sm text-slate-700">{msg}</p>}
    </div>
  </Modal>;
}
