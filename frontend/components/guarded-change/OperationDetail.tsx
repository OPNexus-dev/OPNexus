"use client";

// One operation: its result and the person's actions ("summary"), and the evidence behind it ("evidence"); without a
// part, both together.
import Link from "next/link";
import { useMemo, useState } from "react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Input } from "@/components/ui/Field";
import { useLanguage } from "@/components/LanguageProvider";
import { useConfirm } from "@/components/ui/Confirm";
import { api, GuardedChangeAlert, GuardedChangeOperation, GuardedChangeTestRun } from "@/lib/api";
import { BASIC_STEPS, basicStep, changeLabel, Countdown, OutcomeBadges, partTypeLabel, PreflightView, resultKind, RUN_STEPS, runStep, tOr, VERDICT_TONE } from "./common";
import { evidenceHref } from "@/lib/guardedChangeSubpages";

export function RunProgress({ op }: { op: GuardedChangeOperation }) {
  const { t } = useLanguage();
  const basic = op.level === "basic";
  const at = basic ? basicStep(op.state) : runStep(op.state);
  return <ol className="flex flex-wrap gap-1 text-xs" aria-label={t("guarded_change.ui.progress")}>
    {(basic ? BASIC_STEPS : RUN_STEPS).map((s, i) => <li key={s} className={`rounded-full px-2 py-0.5 ${i < at ? "bg-emerald-100 text-emerald-800" : i === at ? "bg-sky-600 text-white" : "bg-slate-100 text-slate-500"}`}
      aria-current={i === at ? "step" : undefined}>{i + 1}. {t(`guarded_change.ui.step.${s}`)}</li>)}
  </ol>;
}

// What the plugin reports as a value: named for people; anything it may add later shows as it came.
const EXPECT_VALUES = new Set(["answered", "drop", "reject", "blocked"]);
const RESULT_VALUES = new Set(["answered", "refused", "unreachable", "timeout", "error", "no_route", "forwarded"]);
const VERDICT_KEYS: Record<string, string> = { PASS: "passed", FAIL: "failed", INCONCLUSIVE: "inconclusive" };

/** The fixed sentences of the plugin's effect proof ("what was compared"); the two VLAN and VIP ones carry a device name. */
const CHECKED_SENTENCES: [RegExp, string][] = [
  [/^active rule representation and position compared/, "rule"],
  [/^rule disabled: must be absent/, "ruleDisabled"],
  [/^deleted rule must be absent/, "ruleDeleted"],
  [/^loaded pf table equals/, "alias"],
  [/^every part proves its effect/, "changeset"],
  [/^kernel routing table: default route/, "gateway"],
  [/^kernel routing table holds/, "route"],
  [/^the device carries no IPv4 address/, "ifRemoved"],
  [/^ifconfig (\S+): address, mask and VHID/, "vip"],
  [/^ifconfig (\S+): the device is gone/, "vlanGone"],
  [/^ifconfig (\S+): device, VLAN tag/, "vlan"],
  [/^device shows the peer as configured/, "wireguard"],
];
export function checkedText(sentence: string, t: (key: string, params?: Record<string, string>) => string): string {
  for (const [pattern, key] of CHECKED_SENTENCES) {
    const found = pattern.exec(sentence);
    if (found) return t(`guarded_change.checked.${key}`, { device: found[1] ?? "" });
  }
  return sentence;
}

function TestRunView({ title, run }: { title: string; run?: GuardedChangeTestRun | null }) {
  const { t, ts } = useLanguage();
  if (!run) return null;
  const expectText = (v: string) => EXPECT_VALUES.has(v) ? t(`guarded_change.expectLabel.${v}`) : v;
  const resultText = (v: string) => RESULT_VALUES.has(v) ? t(`guarded_change.resultLabel.${v}`) : expectText(v);
  const phoneLabel = (key: string) => <span className="text-slate-500 sm:hidden">{t(`guarded_change.${key}`)}: </span>;
  return <div className="rounded-lg border border-slate-200 p-3">
    <h4 className="mb-2 font-semibold">{title}: <Badge tone={run.overall === "passed" ? "success" : run.overall === "failed" ? "danger" : "warning"}>{t(`guarded_change.overall.${run.overall}`)}</Badge></h4>
    {run.reason && <p className="mb-2 text-sm text-slate-600">{ts(run.reason)}</p>}
    {/* On a phone every probe is a block of its own: the table would have to be pushed sideways to read it. */}
    <table className="block w-full text-left text-xs sm:table [&_th]:pr-3 [&_td]:pr-3 [&_th]:font-medium [&_td]:align-top [&_th]:pb-1 [&_td]:py-1">
      <thead className="hidden sm:table-header-group"><tr className="text-slate-500"><th>{t("guarded_change.probe")}</th><th>{t("guarded_change.verdict")}</th><th>{t("guarded_change.expect")}</th><th>{t("guarded_change.result")}</th><th>{t("guarded_change.runtimeState")}</th><th>{t("guarded_change.evidence")}</th></tr></thead>
      <tbody className="block sm:table-row-group">{(run.probes ?? []).map(p => <tr key={p.id} className="flex flex-wrap items-start border-t border-slate-100 align-top sm:table-row">
        <td className="w-full break-all py-1 font-mono sm:w-auto sm:break-normal">{p.id} {p.kind}→{p.dst}{p.port ? `:${p.port}` : ""}</td>
        <td><Badge tone={VERDICT_TONE[p.verdict] ?? "neutral"}>{VERDICT_KEYS[p.verdict] ? t(`guarded_change.overall.${VERDICT_KEYS[p.verdict]}`) : p.verdict}</Badge></td>
        <td>{phoneLabel("expect")}<span>{expectText(p.expect)}{p.observed ? ` (${resultText(p.observed)})` : ""}</span></td>
        <td>{phoneLabel("result")}<span>{resultText(p.result)}</span></td>
        <td className="break-all">{p.evidence?.runtime_state && <>{phoneLabel("runtimeState")}<span>{p.evidence.runtime_state}</span></>}</td>
        <td className="w-full min-w-0 break-words sm:w-auto"><details><summary className="cursor-pointer">{p.reasons.slice(-1)[0]}</summary><ul className="list-disc pl-4">{p.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>
          {(p.evidence?.pflog ?? []).map((l, i) => <pre key={i} className="whitespace-pre-wrap break-all text-[10px]">{l}</pre>)}</details></td>
      </tr>)}</tbody></table>
    {run.lan_frames_with_test_ip !== undefined && <p className="mt-1 text-xs text-slate-500">{t("guarded_change.isolation", { n: run.lan_frames_with_test_ip, cleanup: run.cleanup?.ok ? "ok" : (run.cleanup?.left ?? []).join(", ") })}</p>}
  </div>;
}

/** Which rule an operation is about: its description; without one the start of the identifier (the whole one as a tooltip). */
function RuleName({ op }: { op: GuardedChangeOperation }) {
  const { t } = useLanguage();
  if (op.change.type && op.change.type !== "rule") return null;
  const description = "rule" in op.change ? op.change.rule?.description : "";
  if (description) return <span className="font-normal" title={op.rule_uuid ?? undefined}>{t("guarded_change.quoted", { name: description })}</span>;
  return op.rule_uuid ? <code className="text-xs" title={op.rule_uuid}>{op.rule_uuid.slice(0, 8)}</code> : null;
}

function EffectProofView({ op }: { op: GuardedChangeOperation }) {
  const { t, ts } = useLanguage();
  const isRule = !op.change.type || op.change.type === "rule";
  // Beta 2.4: the management probe before the confirmation (a pf state of a connection created AFTER the change)
  const mgmtEv = (op.events ?? []).filter(e => e.event === "management_check" && (e as { phase?: string }).phase === "before confirm").slice(-1)[0] as
    { ok?: boolean; probe?: { peer?: string; age_s?: number; since_apply_s?: number; created_after_apply?: boolean | null; why?: string; error?: string } } | undefined;
  const mgmtPath = op.change.management_path === "ack";
  const proof = op.fw_status?.effect_proof;
  const started = (op.events ?? []).filter(e => e.event === "posttest_started").slice(-1)[0] as { behaviour_test?: string; behaviour_reason?: string } | undefined;
  const behaviour = (op.posttest?.probes ?? []).find(p => p.id === "auto-behaviour");
  if (!proof && !op.posttest) return null;
  const row = (label: string, ok: boolean | undefined | null, text: string) => <tr className="flex flex-wrap items-start border-t border-slate-100 align-top sm:table-row">
    <td className="py-1 pr-2">{label}</td><td className="py-1 pr-2 sm:py-0"><Badge tone={ok === true ? "success" : ok === false ? "danger" : "neutral"}>{ok === true ? t("guarded_change.proofOk") : ok === false ? t("guarded_change.proofNo") : "–"}</Badge></td><td className="w-full break-words pb-1 text-xs text-slate-600 sm:w-auto sm:pb-0">{text}</td></tr>;
  return <div className="rounded-lg border border-slate-200 p-3">
    <h4 className="mb-2 font-semibold">{t("guarded_change.proofTitle")}</h4>
    <table className="block w-full text-left text-sm sm:table"><tbody className="block sm:table-row-group">
      {row(t("guarded_change.proofSaved"), proof?.saved?.ok, proof?.saved?.ok ? t("guarded_change.proofSavedText") : JSON.stringify(proof?.saved?.differences ?? {}))}
      {row(t("guarded_change.proofActive"), proof?.active?.ok, proof?.active?.ok ? checkedText(proof?.active?.checked ?? "", t) : (proof?.reason ?? proof?.active?.reason ?? ""))}
      {(proof?.parts ?? []).map(p => row(t("guarded_change.proofPart", { n: String(p.part + 1), type: partTypeLabel(p.type, t) }), p.ok, p.ok ? t("guarded_change.proofOk") : ts(p.reason ?? "")))}
      {op.level !== "basic" && row(t("guarded_change.proofFunctional"), op.posttest ? op.posttest.overall === "passed" : null, op.posttest ? t(`guarded_change.overall.${op.posttest.overall}`) : "")}
      {op.level !== "basic" && row(t("guarded_change.proofBehaviour"), behaviour ? behaviour.verdict === "PASS" : null,
        behaviour ? `${EXPECT_VALUES.has(behaviour.expect) ? t(`guarded_change.expectLabel.${behaviour.expect}`) : behaviour.expect} → ${VERDICT_KEYS[behaviour.verdict] ? t(`guarded_change.overall.${VERDICT_KEYS[behaviour.verdict]}`) : behaviour.verdict}` : (started?.behaviour_test === "profile" ? t("guarded_change.proofBehaviourProfile") : ts(started?.behaviour_reason ?? "")))}
      {(mgmtPath || mgmtEv?.probe) && row(op.level === "basic" ? t("guarded_change.proofMgmt").replace(/^4/, "3") : t("guarded_change.proofMgmt"), mgmtEv?.probe ? mgmtEv.probe.created_after_apply === true : (mgmtEv || op.state === "done" ? false : null),
        mgmtEv?.probe?.created_after_apply === true
          ? t("guarded_change.proofMgmtOk", { peer: (mgmtEv.probe.peer ?? "").split(":")[0], age: String(mgmtEv.probe.age_s ?? "?"), since: String(Math.round(mgmtEv.probe.since_apply_s ?? 0)) })
          : mgmtEv ? t("guarded_change.proofMgmtNo", { why: ts(mgmtEv.probe?.why ?? mgmtEv.probe?.error ?? "") })
          : op.state === "done" ? t("guarded_change.proofMgmtNever") : t("guarded_change.proofMgmtPending"))}
    </tbody></table>
    {(proof?.active?.active_lines ?? []).map((l, i) => <pre key={i} className="mt-1 whitespace-pre-wrap text-[10px]">{l}</pre>)}
    {isRule && op.level !== "basic" && <p className="mt-1 text-xs text-slate-500">{t("guarded_change.proofHint")}</p>}
  </div>;
}

/** Alarms of the firewall or of one operation. The note field belongs to the whole list (one note per action). */
export function AlertsView({ alerts, readOnly, onChanged, title, hint }: { alerts: GuardedChangeAlert[]; readOnly: boolean; onChanged: () => void; title?: string; hint?: string }) {
  const { t, ts, locale, errorMessage } = useLanguage();
  const [note, setNote] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  if (!alerts.length) return null;
  const noteOk = note.trim().length >= 10;
  async function verify(a: GuardedChangeAlert) {
    setMsg(null);
    try { const r = await api.guardedChangeAlertVerify(a.id, note); if (!r.verified) setMsg(t("guarded_change.alertVerifyRefused", { reason: r.reason ?? "" })); else setNote(""); onChanged(); }
    catch (e) { setMsg(errorMessage(e, "guarded_change.ackFailed")); }
  }
  async function ack(list: GuardedChangeAlert[]) {
    setMsg(null); setBusy(true);
    try { for (const a of list) await api.guardedChangeAlertAcknowledge(a.id, note); setNote(""); onChanged(); }
    catch (e) { setMsg(errorMessage(e, "guarded_change.ackFailed")); } finally { setBusy(false); }
  }
  const unacked = alerts.filter(a => !a.acknowledged_at && !a.blocks);
  return <div className="space-y-2">
    {title && <h4 className="font-semibold">{title}</h4>}
    {hint && <p className="text-xs text-slate-500">{hint}</p>}
    {!readOnly && <><p className="text-xs text-slate-500">{t("guarded_change.ui.noteFirst")}</p><div className="flex flex-wrap items-center gap-2">
      <Input className="min-w-64 flex-1" value={note} onChange={e => setNote(e.target.value)} placeholder={t("guarded_change.ackNote")} aria-label={t("guarded_change.ackNote")} />
      {unacked.length > 1 && <Button variant="outline" loading={busy} disabled={!noteOk} onClick={() => ack(unacked)}>{t("guarded_change.ui.ackAll", { n: String(unacked.length) })}</Button>}
    </div></>}
    <ul className="divide-y divide-slate-100 rounded-lg border border-slate-200">{alerts.map(a => <li key={a.id} className="flex flex-wrap items-start justify-between gap-2 p-2 text-sm">
      <div className="min-w-0">
        <p className="font-medium text-slate-800">{tOr(t, `guarded_change.alertLabel.${a.alert}`, a.alert)}
          <span className="ml-2 font-mono text-xs text-slate-400">{a.alert} #{a.seq ?? "–"}</span></p>
        <p className="text-xs text-slate-500">{a.blocks ? <Badge tone="danger">{t("guarded_change.alertBlocks")}</Badge> : <Badge tone="neutral">{t("guarded_change.alertNotify")}</Badge>}
          <span className="ml-1">{t(`guarded_change.alertPhases.${a.phase}`)}</span>
          {a.received_at && <span className="ml-1">· {new Date(a.received_at).toLocaleString(locale)}</span>}
          {a.reason && <span className="ml-1">· {ts(a.reason)}</span>}</p>
        <p className="text-xs text-slate-500">{a.cleared_at ? t("guarded_change.alertCleared", { who: a.cleared_by ?? "" }) : a.acknowledged_at ? t("guarded_change.alertAcked", { who: a.acknowledged_by ?? "" }) : t("guarded_change.alertOpen")}</p>
      </div>
      <div className="flex shrink-0 gap-1">
        {a.blocks && !a.cleared_at && <Button disabled={readOnly || !noteOk} onClick={() => verify(a)}>{t("guarded_change.alertVerify")}</Button>}
        {!a.acknowledged_at && <Button variant="outline" disabled={readOnly || !noteOk || busy} onClick={() => ack([a])}>{t("guarded_change.ui.ackShort")}</Button>}
      </div>
    </li>)}</ul>
    {msg && <p role="alert" className="text-sm text-red-600">{msg}</p>}
  </div>;
}

/** Plugin 0.1.46: a rollback that fails or waits stays open on the firewall - say what it is waiting for. */
function RollbackTrouble({ op }: { op: GuardedChangeOperation }) {
  const { t, locale } = useLanguage();
  const fw = (op.fw_status ?? {}) as { next_retry_ts?: number; blocked_reason?: string };
  const box = "rounded-lg border border-red-300 bg-red-50 p-3 text-sm text-red-900";
  if (op.fw_state === "rollback_failed") return <p role="alert" className={box}>{t("guarded_change.ui.rollbackFailed")}
    {fw.next_retry_ts ? ` ${t("guarded_change.ui.rollbackRetryAt", { time: new Date(fw.next_retry_ts * 1000).toLocaleTimeString(locale) })}` : ""}</p>;
  if (op.fw_state === "rollback_blocked" && fw.blocked_reason === "disk_full") return <p role="alert" className={box}>{t("guarded_change.ui.rollbackDiskFull")}</p>;
  if (op.fw_state === "rollback_blocked" && fw.blocked_reason === "boot_budget") return <p role="alert" className={box}>{t("guarded_change.ui.rollbackBootBudget")}</p>;
  return null;
}

/** Basic protection, the change is live: the two buttons and the time left. */
function KeepCard({ op, readOnly, onKeep, onUndo, busy }: { op: GuardedChangeOperation; readOnly: boolean; onKeep: () => void; onUndo: () => void; busy: boolean }) {
  const { t } = useLanguage();
  return <div className="space-y-3 rounded-xl border-2 border-sky-400 bg-sky-50 p-4" data-testid="gc-keep">
    <p className="text-lg font-semibold text-slate-900">{t("guarded_change.basic.question")} {op.deadline_at && <span className="whitespace-nowrap tabular-nums"><Countdown until={op.deadline_at} /></span>}</p>
    <p className="text-sm text-slate-700">{t("guarded_change.basic.waiting")}</p>
    <div className="flex flex-wrap gap-2">
      <Button onClick={onKeep} disabled={readOnly || busy} loading={busy}>{t("guarded_change.basic.keep")}</Button>
      <Button variant="outline" onClick={onUndo} disabled={readOnly || busy}>{t("guarded_change.basic.undo")}</Button>
    </div>
    <p className="text-xs text-slate-500">{t("guarded_change.basic.hint")}</p>
  </div>;
}

/** The result in plain words. A proven rollback is shown as what it is: stopped and undone, not a red failure. */
function ResultBanner({ op }: { op: GuardedChangeOperation }) {
  const { t, ts } = useLanguage();
  const kind = resultKind(op);
  if (kind === "running") return op.message ? <p className="rounded-lg bg-slate-50 p-3 text-sm">{ts(op.message)}</p> : null;
  const box = { kept: "border-emerald-300 bg-emerald-50", undone: "border-sky-300 bg-sky-50", nothing: "border-slate-300 bg-slate-50", attention: "border-red-300 bg-red-50" }[kind];
  const title = t(`guarded_change.result_.${kind}`);
  // some server messages open with the very words of the heading: show only what follows
  const full = op.message ? ts(op.message) : "";
  const text = full.startsWith(`${title}. `) ? full.slice(title.length + 2) : full;
  return <div role="status" className={`rounded-xl border p-4 ${box}`} data-testid={`gc-result-${kind}`}>
    <p className="text-lg font-semibold text-slate-900">{title}</p>
    {text && <p className="mt-1 text-sm text-slate-700">{text}</p>}
  </div>;
}

export function OperationDetail({ op, readOnly, onChanged, part }: { op: GuardedChangeOperation; readOnly: boolean; onChanged: () => void; part?: "summary" | "evidence" }) {
  const { t, ts, locale, errorMessage } = useLanguage();
  const confirmAction = useConfirm();
  const [note, setNote] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const cmp = op.comparison;
  const timeline = useMemo(() => (op.events ?? []).filter(e => e.event !== "phase"), [op.events]);
  const [busy, setBusy] = useState(false);
  async function abort() {
    if (!(await confirmAction(t("guarded_change.abortConfirm"), { danger: true }))) return;
    try { await api.guardedChangeAbort(op.id); onChanged(); } catch (e) { setMsg(errorMessage(e, "guarded_change.abortFailed")); }
  }
  // "keep" and "undo" of a basic protection: no second question - undo is the safe way, keep is what the card asks
  async function decide(action: (id: string) => Promise<unknown>, fallback: string) {
    setBusy(true); setMsg(null);
    try { await action(op.id); onChanged(); } catch (e) { setMsg(errorMessage(e, fallback)); } finally { setBusy(false); }
  }
  const waiting = op.level === "basic" && op.state === "awaiting_keep";
  const blocking = (op.alerts ?? []).filter(a => a.blocks && !a.cleared_at);
  async function ack() {
    setMsg(null);
    try { await api.guardedChangeAcknowledge(op.id, note); setNote(""); onChanged(); } catch (e) { setMsg(errorMessage(e, "guarded_change.ackFailed")); }
  }
  async function resolve() {
    setMsg(null);
    try {
      const r = await api.guardedChangeResolve(op.id, note);
      if (r.verified) { setNote(""); } else { setMsg(t("guarded_change.resolveRefused", { reason: r.reason ?? "" })); }
      onChanged();
    } catch (e) { setMsg(errorMessage(e, "guarded_change.ackFailed")); }
  }
  async function release() {
    if (!(await confirmAction(t("guarded_change.releaseConfirm"), { danger: true }))) return;
    setMsg(null);
    try { await api.guardedChangeReleaseUnverified(op.id, note); setNote(""); onChanged(); } catch (e) { setMsg(errorMessage(e, "guarded_change.ackFailed")); }
  }
  const summary = part !== "evidence", evidence = part !== "summary";
  return <div className="space-y-4" data-testid="gc-op-detail">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="min-w-0 break-words text-base font-semibold">{op.host_name} · {changeLabel(op.change, t)} <RuleName op={op} /></h3>
      <div className="flex flex-wrap gap-2"><OutcomeBadges op={op} />
        {op.overdue_since && <Badge tone="danger">{t("guarded_change.overdueSince", { t: new Date(op.overdue_since).toLocaleTimeString(locale) })}</Badge>}</div>
    </div>
    {summary && <>
      {op.state !== "done" && <RunProgress op={op} />}
      {waiting && <KeepCard op={op} readOnly={readOnly} busy={busy} onKeep={() => decide(api.guardedChangeKeep, "guarded_change.basic.keepFailed")} onUndo={() => decide(api.guardedChangeAbort, "guarded_change.abortFailed")} />}
      <ResultBanner op={op} />
      <div className="grid grid-cols-1 gap-3 text-sm sm:grid-cols-2 lg:grid-cols-4">
        <div><p className="text-slate-500">{t("guarded_change.basic.protection")}</p><p>{op.level === "basic" ? t("guarded_change.basic.level")
          : `${t("guarded_change.basic.levelFull")} · ${op.profile.name}`}</p></div>
        <div><p className="text-slate-500">{t("guarded_change.changeState")}</p><p className="font-medium">{t(`guarded_change.changeStates.${op.change_state}`)}</p></div>
        <div><p className="text-slate-500">{t("guarded_change.deadline")}</p><p>{op.deadline_at ? <>{new Date(op.deadline_at).toLocaleTimeString(locale)} {op.state !== "done" && <Countdown until={op.deadline_at} />}</> : "–"}</p></div>
        <div><p className="text-slate-500">{t("guarded_change.lock")}</p><p>{op.holds_lock ? t("guarded_change.lockHeld") : t("guarded_change.lockFree")}</p></div>
      </div>
      {op.state !== "done" && <RollbackTrouble op={op} />}
      {op.manual_action && op.holds_lock && <p className="rounded-lg border border-red-300 bg-red-50 p-3 text-sm text-red-900">{ts(op.manual_action)}</p>}
      {op.state !== "done" && !waiting && <div><Button variant="outline" disabled={readOnly} onClick={abort}>{t("guarded_change.abort")}</Button></div>}
    {op.holds_lock && (["done", "reconciling", "overdue", "released"].includes(op.state) || op.fw_state === "rollback_failed") && <div className="space-y-2 rounded-lg border border-slate-200 p-3">
      <p className="text-sm">{t("guarded_change.ackHint")}</p>
      <Input value={note} onChange={e => setNote(e.target.value)} placeholder={t("guarded_change.ackNote")} aria-label={t("guarded_change.ackNote")} />
      <div className="flex flex-wrap gap-2">
        <Button variant="outline" disabled={readOnly || note.trim().length < 10} onClick={ack}>{t("guarded_change.ack")}</Button>
        {((op.state === "done" && (op.outcome === "conflict" || op.outcome === "failed")) || (op.state !== "done" && op.fw_state === "rollback_failed")) &&
          <Button disabled={readOnly || note.trim().length < 10} onClick={resolve}>{t("guarded_change.resolve")}</Button>}
        {op.state !== "done" && op.state !== "released" && <Button variant="outline" disabled={readOnly || note.trim().length < 10} onClick={release}>{t("guarded_change.releaseUnverified")}</Button>}
        {(op.state === "released" || op.state === "done") && op.fw_state === "unknown_operation" &&
          <Button variant="outline" disabled={readOnly || note.trim().length < 10} onClick={release}>{t("guarded_change.releaseFinal")}</Button>}
      </div>
      <p className="text-xs text-slate-500">{t("guarded_change.ackLevels")}</p>
    </div>}
    {op.acknowledged_by && <p className="text-sm text-slate-600">{t("guarded_change.acked", { who: op.acknowledged_by, note: op.ack_note ?? "" })}</p>}
    {op.resolution === "verified" && <p className="rounded-lg bg-emerald-50 p-3 text-sm text-emerald-800">{t("guarded_change.resolvedVerified", { who: op.resolved_by ?? "", note: op.resolution_note ?? "" })}</p>}
    {op.resolution === "released_unverified" && <p className="rounded-lg border border-red-300 bg-red-50 p-3 text-sm text-red-900">{t("guarded_change.releasedUnverified", { who: op.resolved_by ?? "", note: op.resolution_note ?? "" })}</p>}
    {msg && <p role="alert" className="text-sm text-red-600">{msg}</p>}
      {part === "summary" && <>
        <AlertsView alerts={blocking} readOnly={readOnly} onChanged={onChanged} title={t("guarded_change.alertsTitle")} hint={t("guarded_change.alertsHint")} />
        {op.level !== "basic" && op.profile.source_iface && <p className="text-xs text-slate-500">{t("guarded_change.perspectiveText", { iface: op.profile.source_iface, ip: op.profile.test_ip })}</p>}
        <p><Link className="text-sm font-medium text-sky-700 underline" href={evidenceHref(op.id)}>{t("guarded_change.basic.evidence")}</Link></p>
      </>}
    </>}
    {evidence && <>
    <EffectProofView op={op} />
    <TestRunView title={t("guarded_change.posttest")} run={op.posttest} />
    <TestRunView title={t("guarded_change.pretest")} run={op.pretest} />
    <AlertsView alerts={op.alerts ?? []} readOnly={readOnly} onChanged={onChanged} title={t("guarded_change.alertsTitle")} hint={t("guarded_change.alertsHint")} />
    {cmp?.fields && cmp.fields.length > 0 && <div>
      <h4 className="mb-1 font-semibold">{t("guarded_change.comparison")}</h4>
      <p className="mb-1 text-sm">{t("guarded_change.activeNow")}: <strong>{cmp.change_active_in_config}</strong> · {t("guarded_change.inPf")}: {cmp.rule_label_in_loaded_ruleset ? t("guarded_change.yes") : t("guarded_change.no")}</p>
      <div className="overflow-x-auto"><table className="w-full text-left text-xs [&_th]:pr-3 [&_td]:pr-3 [&_th]:font-medium [&_td]:align-top [&_th]:pb-1 [&_td]:py-1"><thead><tr className="text-slate-500"><th>{t("guarded_change.field")}</th><th>{t("guarded_change.before")}</th><th>Guarded Change</th><th>{t("guarded_change.current")}</th><th>{t("guarded_change.fieldClass")}</th></tr></thead>
        <tbody>{cmp.fields.map(f => <tr key={f.field} className="border-t border-slate-100"><td className="font-mono">{f.field}{f.ours ? " *" : ""}</td><td>{f.pre || "–"}</td><td>{f.guarded_change || "–"}</td><td className={f.current !== f.guarded_change ? "font-semibold text-red-700" : ""}>{f.current || "–"}</td><td>{f.class}</td></tr>)}</tbody></table></div>
      <p className="mt-1 text-xs text-slate-500">{t("guarded_change.comparisonHint")}</p>
    </div>}
    {op.preflight && <details><summary className="cursor-pointer text-sm font-semibold">{t("guarded_change.coverage")}</summary><PreflightView pf={op.preflight} /></details>}
    <details><summary className="cursor-pointer text-sm font-semibold">{t("guarded_change.timeline")}</summary>
      <ol className="mt-2 space-y-1 text-xs">{timeline.map((e, i) => <li key={i}><span className="text-slate-500">{new Date(e.t).toLocaleTimeString(locale)}</span> <code>{e.event}</code> {JSON.stringify(Object.fromEntries(Object.entries(e).filter(([k]) => k !== "t" && k !== "event"))).slice(0, 300)}</li>)}</ol>
    </details>
    </>}
  </div>;
}
