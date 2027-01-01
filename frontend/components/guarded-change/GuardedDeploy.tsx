"use client";

// "Deploy guarded": an OPNexus rule deployed through Guarded Change - with basic protection (the firewall undoes it unless it
// is kept) or with tests before and after; the firewall itself rolls back. The change is what the normal deploy would write
// there; the backend checks that again at the start.
import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/Button";
import { FieldGroup, Input, Select } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { Loading } from "@/components/ui/Loading";
import { useLanguage } from "@/components/LanguageProvider";
import { useApproval } from "@/components/ApprovalRequestDialog";
import { DeployCommentField, useDeployCommentRequired } from "@/components/DeployCommentField";
import { api, GuardedChangeCapability, GuardedChangeLevel, GuardedChangePreview, GuardedChangeProbe, GuardedChangeProfile, GuardedChangeSingle, GuardedChangeStepWrite } from "@/lib/api";
import { fieldLabel, LevelChoice, newKey, supportsBasic } from "./common";
import { newTestHref, setupHref } from "@/lib/guardedChangeSubpages";
import { PreviewView } from "./ChangeTab";
import { StartNotes, StartNotesAll } from "./StartNotes";
import { StartedNotice } from "./StartedNotice";
import { usePermissions } from "@/lib/usePermissions";

/** The comment of a rule deploy as the request carries it: left out when empty. */
const withComment = (comment?: string) => comment?.trim() ? { comment: comment.trim() } : {};

/** A value of the change as the person reads it: an emptied field is part of the change; categories travel as the firewall's UUIDs. */
const YES_NO_FIELDS = new Set(["enabled", "quick", "log"]);
const shownValue = (field: string, value: string, t: (key: string) => string) => value === "" ? "–"
  : field === "categories" ? String(value.split(",").length)
  : YES_NO_FIELDS.has(field) && (value === "1" || value === "0") ? t(value === "1" ? "guarded_change.yes" : "guarded_change.no") : value;

export function GuardedDeployButton({ ruleId, hostId, hostName, disabled, initialComment }: { ruleId: string; hostId: string; hostName: string; disabled?: boolean; initialComment?: string }) {
  const { t } = useLanguage();
  const [open, setOpen] = useState(false);
  const held = usePermissions();
  // a guarded rule deploy is a rule deploy AND a Guarded Change operation: both rights (the server checks the same)
  if (held.loaded && held.known && !(held.permissions.has("guarded_change.operate") && held.permissions.has("policy.deploy"))) return null;
  return <>
    <Button className="mt-3" variant="outline" disabled={disabled} onClick={() => setOpen(true)}>{t("guarded_change.guarded.button")}</Button>
    {open && <GuardedDeployDialog ruleId={ruleId} hostId={hostId} hostName={hostName} initialComment={initialComment} onClose={() => setOpen(false)} />}
  </>;
}

function GuardedDeployDialog({ ruleId, hostId, hostName, initialComment, onClose }: { ruleId: string; hostId: string; hostName: string; initialComment?: string; onClose: () => void }) {
  const { t, ts, errorMessage } = useLanguage();
  const [comment, setComment] = useState(initialComment ?? "");
  const commentRequired = useDeployCommentRequired();
  const approval = useApproval();
  const key = useRef(newKey());
  const [cap, setCap] = useState<GuardedChangeCapability | null>(null);
  const [profiles, setProfiles] = useState<GuardedChangeProfile[] | null>(null);
  const [profileId, setProfileId] = useState("");
  const [chosen, setChosen] = useState<GuardedChangeLevel | null>(null);
  const [sequence, setSequence] = useState("");
  const [change, setChange] = useState<GuardedChangeSingle | null>(null);
  const [blocked, setBlocked] = useState(false);
  const [hybrid, setHybrid] = useState(false);      // IPv4+IPv6: Guarded Change cannot test it, the server refuses it
  const [preview, setPreview] = useState<GuardedChangePreview | null>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [started, setStarted] = useState<{ id: string; basic: boolean } | null>(null);
  useEffect(() => {
    api.guardedChangeCapability(hostId).then(setCap).catch(() => setCap({ reachable: false, supported: false, problems: [t("guarded_change.capUnreachable")] }));
    api.guardedChangeProfiles().then(all => { const mine = all.filter(p => p.host_id === hostId); setProfiles(mine); setProfileId((mine.find(p => p.is_default) ?? mine[0])?.id ?? ""); }).catch(() => setProfiles([]));
    api.guardedChangeRuleChange(hostId, ruleId).then(r => { setSequence(r.suggested_sequence ?? ""); setBlocked(r.normal_deploy_open); setHybrid(!!r.unsupported); }).catch(e => setMsg(errorMessage(e, "guarded_change.guarded.loadFailed")));
  }, [hostId, ruleId]);
  useEffect(() => {
    setPreview(null);
    api.guardedChangeRuleChange(hostId, ruleId, sequence.trim() || undefined).then(r => { setChange(r.change); setHybrid(!!r.unsupported); }).catch(() => setChange(null));
  }, [hostId, ruleId, sequence]);
  async function showPreview() {
    if (!change) return;
    setBusy(true); setMsg(null);
    try { setPreview(await api.guardedChangePreview(hostId, { profile_id: profileId, change })); }
    catch (e) { setMsg(errorMessage(e, "guarded_change.previewFailed")); } finally { setBusy(false); }
  }
  async function adopt(p: GuardedChangeProbe) {
    const prof = profiles?.find(x => x.id === profileId);
    if (!prof) return;
    const { id: _id, created_by: _c, created_at: _a, updated_at: _u, ...rest } = prof;
    try {
      const saved = await api.guardedChangeUpdateProfile(prof.id, { ...rest, probes: [...prof.probes.filter(x => x.id !== p.id), p] });
      setProfiles(ps => (ps ?? []).map(x => x.id === saved.id ? saved : x));
      setMsg(t("guarded_change.previewProbeAdded", { id: p.id }));
    } catch (e) { setMsg(errorMessage(e, "guarded_change.previewFailed")); }
  }
  async function start() {
    if (!change) return;
    setBusy(true); setMsg(null);
    try {
      const protect = basic ? { level: "basic" as const } : { profile_id: profileId };
      const out = await approval.guard(() => api.guardedChangeStart(hostId, { ...protect, change, request_key: key.current, source_rule_id: ruleId, ...withComment(comment) }));
      key.current = newKey();
      if (out.pending) { if (out.request) setMsg(t("guarded_change.approvalRequested")); return; }
      setStarted({ id: out.value.id, basic });
    } catch (e) { setMsg(errorMessage(e, "guarded_change.startFailed")); } finally { setBusy(false); }
  }
  const canBasic = supportsBasic(cap);
  const level: GuardedChangeLevel = chosen ?? (canBasic && profiles?.length === 0 ? "basic" : "full");
  const basic = level === "basic";
  const usable = !hybrid && cap?.supported && (basic ? canBasic : !!profiles && profiles.length > 0);
  const ready = usable && profiles && change && !blocked;
  return <Modal title={t("guarded_change.guarded.title", { host: hostName })} onClose={() => { if (!busy) onClose(); }} wide>
    <div className="space-y-4">
      <p className="text-sm text-slate-600">{t(basic ? "guarded_change.basic.waiting" : "guarded_change.guarded.intro")}</p>
      {!cap || profiles === null ? <Loading className="py-2">{t("common.loading")}</Loading> : hybrid ? <p role="status" className="rounded-lg bg-amber-50 p-3 text-sm text-amber-900">{t("guarded_change.guarded.host_hybrid")}</p> : <>
        {!cap.supported && <p className="rounded-lg bg-amber-50 p-3 text-sm text-amber-900">{t("guarded_change.guarded.notSupported")} {cap.problems.map(p => ts(p)).join(" · ")}
          {" "}<Link className="text-sky-700 underline" href={setupHref(hostId)}>{t("guarded_change.hostAction.check")}</Link></p>}
        {canBasic && !started && <LevelChoice value={level} onChange={v => { setChosen(v); setPreview(null); }} />}
        {cap.supported && !basic && profiles.length === 0 && <p className="rounded-lg bg-amber-50 p-3 text-sm text-amber-900">{t("guarded_change.guarded.noProfile")}
          {" "}<Link className="text-sky-700 underline" href={newTestHref(hostId)}>{t("guarded_change.basic.createTest")}</Link></p>}
        {blocked && <p className="rounded-lg bg-amber-50 p-3 text-sm text-amber-900">{t("guarded_change.guarded.normalOpen")}</p>}
        {usable && !started && <fieldset disabled={busy} className="space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            {!basic && <FieldGroup label={t("guarded_change.profile")}><Select value={profileId} onChange={e => setProfileId(e.target.value)}>{profiles.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}</Select></FieldGroup>}
            <FieldGroup label={fieldLabel(t, "sequence")} hint={t("guarded_change.guarded.sequenceHint")}><Input value={sequence} inputMode="numeric" placeholder="45" onChange={e => setSequence(e.target.value.replace(/\D/g, ""))} /></FieldGroup>
          </div>
          {change && <div className="rounded-lg bg-slate-50 p-3 text-sm">
            <p className="mb-1 font-medium">{t(change.op === "set" ? "guarded_change.guarded.willSet" : "guarded_change.guarded.willAdd")}</p>
            <p className="font-mono text-xs text-slate-600">{Object.entries("rule" in change ? change.rule ?? {} : {}).map(([k, v]) => `${fieldLabel(t, k)}: ${shownValue(k, String(v), t)}`).join(" · ")}</p>
          </div>}
          <StartNotes hostId={hostId} profileId={profileId} basic={basic} change={change} />
          <DeployCommentField value={comment} onChange={setComment} required={commentRequired} disabled={busy} />
          <div className="flex flex-wrap gap-2">
            {!basic && <Button variant="outline" onClick={showPreview} disabled={!ready} loading={busy && !preview}>{t("guarded_change.preview")}</Button>}
            <Button onClick={start} disabled={!ready || (commentRequired && !comment.trim())} loading={busy}>{t(approval.requires([hostId], "policy") ? "guarded_change.startWithApproval" : "guarded_change.guarded.start")}</Button>
          </div>
          {preview && <PreviewView p={preview} onAdopt={adopt} />}
        </fieldset>}
        {started && <StartedNotice opId={started.id} basic={started.basic} text={t("guarded_change.guarded.started")} />}
        {msg && <p role="status" className="text-sm text-slate-700">{msg}</p>}
      </>}
    </div>
  </Modal>;
}


type HostReadiness = { host_id: string; host_name: string; loading: boolean; installed?: boolean; plugin: boolean; basic: boolean; busy: boolean; hybrid?: boolean; profile?: GuardedChangeProfile; change?: GuardedChangeSingle; why?: string };
type ReadyState = "loading" | "ready" | "no_plugin" | "unusable" | "no_profile" | "plugin_old" | "hybrid" | "busy";

/** What one firewall can do with the chosen protection. */
function readiness(r: HostReadiness, level: GuardedChangeLevel): ReadyState {
  if (r.loading) return "loading";
  if (r.hybrid) return "hybrid";      // before the rest: no plugin, test profile or waiting would change it
  if (!r.plugin) return r.installed ? "unusable" : "no_plugin";      // installed, but too old or an untested OPNsense: not "no plugin"
  if (level === "full" && !r.profile) return "no_profile";
  if (level === "basic" && !r.basic) return "plugin_old";
  return r.busy ? "busy" : "ready";
}

/** The default way to deploy a rule while Guarded Change is on: every changed firewall that can be protected gets the rule
 *  through Guarded Change (one operation, or a rollout one firewall after the other); the others keep the normal deploy,
 *  which afterwards only touches the firewalls Guarded Change did not take (the guarded ones count as deployed). */
export function GuardedDeployAll({ ruleId, hosts, disabled, comment, commentRequired, onStarted }: { ruleId: string; hosts: { host_id: string; host_name: string }[]; disabled?: boolean;
  /** the comment of this deploy: the field is the rule review's own, one for the guarded and the normal way */
  comment?: string; commentRequired?: boolean; onStarted?: () => void }) {
  const { t, errorMessage } = useLanguage();
  const approval = useApproval();
  const held = usePermissions();
  const key = useRef(newKey());
  const [rows, setRows] = useState<HostReadiness[]>(hosts.map(h => ({ ...h, loading: true, plugin: false, basic: false, busy: false })));
  const [chosen, setChosen] = useState<GuardedChangeLevel | null>(null);
  const [autoKeep, setAutoKeep] = useState(false);
  const [managementPort, setManagementPort] = useState<boolean | null>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [done, setDone] = useState<{ opId?: string; rolloutId?: string; basic: boolean } | null>(null);
  const ids = hosts.map(h => h.host_id).join();
  useEffect(() => {
    let live = true;
    api.guardedChangeProfiles().catch(() => [] as GuardedChangeProfile[]).then(async profiles => {
      const out = await Promise.all(hosts.map(async (h): Promise<HostReadiness> => {
        const mine = profiles.filter(p => p.host_id === h.host_id);
        const profile = mine.find(p => p.is_default) ?? (mine.length === 1 ? mine[0] : undefined);
        const cap = await api.guardedChangeCapability(h.host_id).catch(() => null);
        const base = { ...h, loading: false, installed: !!cap?.reachable, plugin: !!cap?.supported, basic: supportsBasic(cap), busy: false, profile, why: cap?.problems?.[0] };
        // asked for every firewall: that the rule is IPv4+IPv6 counts before anything about the plugin
        const r = await api.guardedChangeRuleChange(h.host_id, ruleId).catch(() => null);
        return { ...base, busy: !!r?.normal_deploy_open, hybrid: !!r?.unsupported, change: r?.change };
      }));
      if (live) setRows(out);
    });
    return () => { live = false; };
  }, [ruleId, ids]);
  if (held.loaded && held.known && !(held.permissions.has("guarded_change.operate") && held.permissions.has("policy.deploy"))) return null;
  const loading = rows.some(r => r.loading);
  const canBasic = rows.some(r => r.basic);
  const level: GuardedChangeLevel = chosen ?? (!loading && canBasic && !rows.some(r => r.profile) ? "basic" : "full");
  const basic = level === "basic";
  const ready = rows.filter(r => readiness(r, level) === "ready");
  const noteTargets = loading ? [] : ready.flatMap(r => r.change ? [{ hostId: r.host_id, profileId: basic ? "" : r.profile?.id ?? "", change: r.change }] : []);
  // a rule on a management port: the access check proves OPNexus' own way only, so a person has to press "Keep"
  const mayAutoKeep = basic && ready.length > 1 && noteTargets.length === ready.length && managementPort === false;
  async function start() {
    setBusy(true); setMsg(null);
    try {
      const steps: (GuardedChangeStepWrite & { hostId: string })[] = [];
      for (const r of ready) {
        const first = await api.guardedChangeRuleChange(r.host_id, ruleId);
        const change = first.suggested_sequence ? (await api.guardedChangeRuleChange(r.host_id, ruleId, first.suggested_sequence)).change : first.change;
        steps.push(basic ? { hostId: r.host_id, level: "basic", host_id: r.host_id, change } : { hostId: r.host_id, profile_id: r.profile!.id, change });
      }
      if (steps.length === 1) {
        const s0 = steps[0];
        const protect = s0.level === "basic" ? { level: "basic" as const } : { profile_id: s0.profile_id };
        const out = await approval.guard(() => api.guardedChangeStart(s0.hostId, { ...protect, change: s0.change, request_key: key.current, source_rule_id: ruleId, ...withComment(comment) }));
        key.current = newKey();
        if (out.pending) { if (out.request) setMsg(t("guarded_change.approvalRequested")); return; }
        setDone({ opId: out.value.id, basic });
      } else {
        const rollout = await api.guardedChangeRolloutStart({ name: t("guarded_change.guarded.rolloutName"), mode: "sequential", request_key: key.current, ...withComment(comment),
          ...(mayAutoKeep && autoKeep ? { auto_keep: true } : {}),
          steps: steps.map(({ hostId: _h, ...step }) => ({ ...step, source_rule_id: ruleId })) });
        key.current = newKey();
        setDone({ rolloutId: rollout.id, basic: basic && !(mayAutoKeep && autoKeep) });
      }
      onStarted?.();
    } catch (e) { setMsg(errorMessage(e, "guarded_change.startFailed")); } finally { setBusy(false); }
  }
  const label = (r: HostReadiness) => {
    const state = readiness(r, level);
    if (state === "ready") return basic ? t("guarded_change.guarded.hostReadyBasic") : t("guarded_change.guarded.hostReady", { profile: r.profile?.name ?? "" });
    return state === "loading" ? t("common.loading") : t(`guarded_change.guarded.host_${state}`);
  };
  return <div className="rounded-xl border border-sky-200 bg-sky-50 p-3" data-testid="gc-guarded-all">
    <p className="text-sm font-medium text-slate-800">{t("guarded_change.guarded.allTitle")}</p>
    {canBasic && !done && <div className="mt-2"><LevelChoice value={level} onChange={setChosen} /></div>}
    <ul className="mt-2 space-y-1 text-sm">{rows.map(r => <li key={r.host_id} className="flex flex-wrap justify-between gap-2">
      <span>{r.host_name}</span>
      <span className={readiness(r, level) === "ready" ? "text-emerald-800" : "text-slate-600"}>{label(r)}
        {readiness(r, level) === "no_profile" && <> · <Link className="text-sky-700 underline" href={newTestHref(r.host_id)}>{t("guarded_change.basic.createTest")}</Link></>}
        {(readiness(r, level) === "no_plugin" || readiness(r, level) === "unusable") && <> · <Link className="text-sky-700 underline" href={setupHref(r.host_id)}>{t("guarded_change.hostAction.check")}</Link></>}</span>
    </li>)}</ul>
    {!done && ready.length > 0 && !loading && <div className="mt-2"><StartNotesAll targets={noteTargets} onManagementPort={setManagementPort} /></div>}
    {!done && <div className="mt-3 flex flex-wrap items-center gap-3">
      <Button onClick={start} loading={busy} disabled={disabled || busy || ready.length === 0 || loading || (commentRequired && !comment?.trim())}>
        {t(ready.length > 1 ? "guarded_change.guarded.allStartMany" : "guarded_change.guarded.allStart", { n: String(ready.length) })}</Button>
      {mayAutoKeep && <label className="flex items-center gap-2 text-sm text-slate-700"><input type="checkbox" checked={autoKeep} onChange={e => setAutoKeep(e.target.checked)} />{t("guarded_change.basic.autoKeep")}</label>}
      {basic && ready.length > 1 && managementPort === true && <p className="text-xs text-amber-800">{t("guarded_change.guarded.noAutoKeep")}</p>}
      {ready.length < rows.length && !loading && <p className="text-xs text-slate-600">{t("guarded_change.guarded.allRest")}</p>}
    </div>}
    {done && <StartedNotice className="mt-3" opId={done.opId} rolloutId={done.rolloutId} basic={done.basic} text={t(done.rolloutId ? "guarded_change.guarded.rolloutStarted" : "guarded_change.guarded.started")} />}
    {msg && <p role="status" className="mt-2 text-sm text-slate-700">{msg}</p>}
  </div>;
}
