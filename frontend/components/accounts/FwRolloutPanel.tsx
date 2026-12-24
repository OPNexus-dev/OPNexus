"use client";

import { AlertTriangle, CheckCircle2, Clock, RefreshCw, Rocket, ShieldCheck, ShieldX } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApprovalBadge, useApproval } from "@/components/ApprovalRequestDialog";
import { useLanguage } from "@/components/LanguageProvider";
import { useFindingText } from "@/components/accounts/FindingText";
import { useRiskAck } from "@/components/accounts/useRiskAck";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { useConfirm } from "@/components/ui/Confirm";
import { Input } from "@/components/ui/Field";
import { Loading } from "@/components/ui/Loading";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { useToast } from "@/components/ui/Toast";
import { InfoTip } from "@/components/ui/Tooltip";
import { api } from "@/lib/api";
import { FwAccessAfter, FwChange, FwDeployBody, FwHostCheck, FwKind, FwObject, FwPreview, FwPreviewHost, FwRemoveBody, FwTargetCheck, fwChangeValue, fwFieldLabel, pendingOf, secondsUntil, waveBody } from "@/lib/fwAccounts";
import Link from "next/link";

interface RolloutCalls {
  preview: (id: string, ids?: string[]) => Promise<FwPreview>;
  check: (id: string, ids?: string[]) => Promise<FwTargetCheck>;
  deploy: (id: string, body: FwDeployBody) => Promise<unknown>;
  confirm: (id: string) => Promise<unknown>;
  remove: (id: string, hostId: string, body: FwRemoveBody) => Promise<void>;
  retry: (id: string, hostId: string) => Promise<void>;
  release: (id: string, hostId: string) => Promise<void>;
}

/** The calls of the rollout, the same for an account and a group (the routes differ only in their prefix). */
function callsFor(kind: FwKind): RolloutCalls {
  return kind === "account" ? {
    preview: (id: string, ids?: string[]) => api.previewFwAccount(id, ids),
    check: (id: string, ids?: string[]) => api.fwAccountTargetCheck(id, ids),
    deploy: (id: string, body: FwDeployBody) => api.deployFwAccount(id, body),
    confirm: (id: string) => api.confirmFwAccount(id),
    remove: (id: string, hostId: string, body: FwRemoveBody) => api.removeFwAccountFromHost(id, hostId, body),
    retry: (id: string, hostId: string) => api.retryFwAccountRollback(id, hostId),
    release: (id: string, hostId: string) => api.releaseFwAccountHost(id, hostId),
  } : {
    preview: (id: string, ids?: string[]) => api.previewFwGroup(id, ids),
    check: (id: string, ids?: string[]) => api.fwGroupTargetCheck(id, ids),
    deploy: (id: string, body: FwDeployBody) => api.deployFwGroup(id, body),
    confirm: (id: string) => api.confirmFwGroup(id),
    remove: (id: string, hostId: string, body: FwRemoveBody) => api.removeFwGroupFromHost(id, hostId, body),
    retry: (id: string, hostId: string) => api.retryFwGroupRollback(id, hostId),
    release: (id: string, hostId: string) => api.releaseFwGroupHost(id, hostId),
  };
}

/** The order the fields of a change are shown in (the order a person fills the form in), and which rows are worth showing: not a field that is empty before and after. */
const FIELD_ORDER = ["name", "descr", "description", "email", "comment", "disabled", "expires", "shell", "priv", "group_memberships", "authorizedkeys", "source_networks"];
function shownChanges(changes: readonly FwChange[]): FwChange[] {
  const empty = (v: unknown) => v == null || v === "" || v === 0 || v === "0" || (Array.isArray(v) && v.length === 0);
  const rank = (field: string) => (FIELD_ORDER.indexOf(field) === -1 ? FIELD_ORDER.length : FIELD_ORDER.indexOf(field));
  return changes.filter((c) => c.field === "disabled" ? (c.before ?? "0") !== (c.after ?? "0") : !(empty(c.before) && empty(c.after))).sort((a, b) => rank(a.field) - rank(b.field));
}

const ACTIONABLE = ["create", "update", "remove"];
const isActionable = (h: FwPreviewHost) => ACTIONABLE.includes(h.action);

/** One value of the changes table: nothing as a dash, the rights by name, a key count as a number, everything else as text. */
function useValueText() {
  const { t } = useLanguage();
  return (change: FwChange, which: "before" | "after") => fwChangeValue(t, change, which);
}

/** The names of the changed fields as the reader knows them ("Comment, Rights"); `absent` is the object missing on the firewall. */
function useDriftFields() {
  const { t } = useLanguage();
  return (fields: readonly string[]) => fields.map((f) => (t(`accounts.field.${f}`) !== `accounts.field.${f}` ? t(`accounts.field.${f}`) : f)).join(", ");
}

function AccessAfter({ access }: { access: FwAccessAfter }) {
  const { t } = useLanguage();
  return (
    <div role="group" aria-label={t("accounts.access.title")} className="mt-3 rounded-lg border border-slate-200 p-3 text-sm">
      <p className="mb-2 font-medium text-slate-700">{t("accounts.access.title")}</p>
      <dl className="grid gap-x-4 gap-y-1.5 sm:grid-cols-[max-content_1fr]">
        <dt className="text-slate-500">{t("accounts.access.management")}</dt>
        <dd className="flex flex-wrap items-center gap-2">
          <span className="break-all">{access.management_account ?? t("accounts.access.unknown")}</span>
          {access.management_ok
            ? <Badge tone="success"><ShieldCheck size={13} aria-hidden="true" />{t("accounts.access.managementOk")}</Badge>
            : <Badge tone="danger"><ShieldX size={13} aria-hidden="true" />{t("accounts.access.managementLost")}</Badge>}
        </dd>
        <dt className="text-slate-500">{t("accounts.access.administrators")}</dt>
        <dd>
          {t("accounts.access.adminsCount", { before: access.administrators_before.length, after: access.administrators.length })}
          {access.administrators.length > 0 && <span className="break-all text-slate-500">{" "}({access.administrators.join(", ")})</span>}
          {access.administrators.length === 0 && <span className="text-red-600">{" "}{t("accounts.access.nobody")}</span>}
        </dd>
        <dt className="text-slate-500">{t("accounts.access.lost")}</dt>
        <dd className="break-all">{access.lost.length > 0 ? <span className="text-red-600">{access.lost.join(", ")}</span> : t("accounts.access.nothingLost")}</dd>
      </dl>
    </div>
  );
}

/**
 * The rollout of one central firewall account or group (1.47, B-2a): the read-only check of every target (blocks that stop it, risks that must be confirmed
 * one by one, warnings, the field-by-field changes and who can still sign in afterwards), the choice of a wave (a subset of the firewalls; the rest is "later"),
 * the rollout itself with its confirmation window, and what is left of former targets. Nothing is written before the person presses "Roll out"; the server checks
 * everything again. A firewall that cannot be rolled out safely (a block) stops the whole wave: blocks cannot be confirmed away.
 */
export function FwRolloutPanel({ kind, object, onChanged }: { kind: FwKind; object: FwObject; onChanged: () => void | Promise<void> }) {
  const { t, ts, errorMessage } = useLanguage();
  const text = useFindingText();
  const valueText = useValueText();
  const driftFields = useDriftFields();
  const confirmAction = useConfirm();
  const approval = useApproval({ onAsk: () => setBusy(false) });
  const toast = useToast();
  const risk = useRiskAck();
  const lacksDeploy = useMissingPermission("accounts.deploy");
  const calls = useMemo(() => callsFor(kind), [kind]);
  const name = "username" in object ? object.username : object.name;

  const [plan, setPlan] = useState<FwPreview | null>(null);
  const [check, setCheck] = useState<{ key: string; data: FwTargetCheck } | null>(null);
  const [checking, setChecking] = useState(false);
  const [excluded, setExcluded] = useState<string[]>([]);
  const [ticked, setTicked] = useState<string[]>([]);
  const [comment, setComment] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [now, setNow] = useState(() => Date.now());
  // The firewalls this panel itself rolled out to (RV39): an open change there is the one just made, not "an earlier rollout".
  const [startedHere, setStartedHere] = useState<string[]>([]);
  const active = useRef(true);
  useEffect(() => { active.current = true; return () => { active.current = false; }; }, []);

  const excludedRef = useRef(excluded);
  excludedRef.current = excluded;

  const actionable = useMemo(() => (plan?.hosts ?? []).filter(isActionable).map((h) => h.host_id), [plan]);
  // The check also reads the targets that need nothing: a change made there by hand shows up (and makes the target actionable), see `driftMismatch`.
  const unchanged = useMemo(() => (plan?.hosts ?? []).filter((h) => h.action === "unchanged").map((h) => h.host_id), [plan]);
  const selected = useMemo(() => actionable.filter((id) => !excluded.includes(id)), [actionable, excluded]);
  const selectedKey = [...selected].sort().join(",");
  const wave = waveBody(selected, actionable);

  /** `ids`: the chosen wave, `all`: every actionable target, `quiet`: the targets that need nothing (read as well, so that a hand-made change is seen). */
  const runCheck = useCallback(async (ids: string[], all: string[], quiet: string[] = []) => {
    if (ids.length === 0 && quiet.length === 0) { setCheck(null); return; }
    setChecking(true);
    try {
      const data = await calls.check(object.id, waveBody([...ids, ...quiet], [...all, ...quiet]));
      if (active.current) setCheck({ key: [...ids].sort().join(","), data });
    } catch (e) {
      if (active.current) { setCheck(null); setError(errorMessage(e, "accounts.rollout.checkFailed")); }
    } finally { if (active.current) setChecking(false); }
  }, [calls, object.id, errorMessage]);

  // What the object looks like to the rollout (database only); the live check follows. Read again whenever the object or one of its deployments changed.
  const signature = `${object.updated_at}|${object.deployments.map((d) => `${d.host_id}:${d.status}:${(d.drift_fields ?? []).join("+")}`).join(",")}`;
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const p = await calls.preview(object.id);
      if (!active.current) return;
      setPlan(p);
      const ids = p.hosts.filter(isActionable).map((h) => h.host_id);
      const quiet = p.hosts.filter((h) => h.action === "unchanged").map((h) => h.host_id);
      setLoading(false);
      await runCheck(ids.filter((id) => !excludedRef.current.includes(id)), ids, quiet);
    } catch (e) {
      if (active.current) { setError(errorMessage(e, "accounts.rollout.loadFailed")); setLoading(false); }
    }
  }, [calls, object.id, runCheck, errorMessage]);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => { load(); }, [object.id, signature]);

  const pending = pendingOf(object.deployments);
  // "Sign in with this account in a private window" is only something a person can do when somebody set a password (a new account has a random one nobody knows) and the
  // account is not being taken off the firewall.
  // A removal has no sign-in to try and no password to talk about: it gets a sentence of its own (RV18a, B6).
  const removing = kind === "account" && pending.length > 0 && pending.every((d) => (d as { ensure?: string }).ensure === "absent");
  const signInPossible = pending.some((d) => (d as { password_state?: string; ensure?: string }).password_state === "set" && (d as { ensure?: string }).ensure !== "absent");
  useEffect(() => {
    if (pending.length === 0) return;
    const tick = setInterval(() => setNow(Date.now()), 1000);
    const poll = setInterval(() => { onChanged(); }, 5000);
    return () => { clearInterval(tick); clearInterval(poll); };
  }, [pending.length, onChanged]);

  // "An earlier rollout is still open" is only true for a rollout that somebody else (or an earlier visit) started: never for the one this panel just made.
  const hadPending = useRef(false);
  useEffect(() => {
    // forget the rollouts made here once the open change is over (confirmed or taken back), not before it shows up in the list
    if (pending.length > 0) hadPending.current = true;
    else if (hadPending.current) { hadPending.current = false; setStartedHere([]); }
  }, [pending.length]);
  const ownRollout = pending.length > 0 && pending.every((d) => startedHere.includes(d.host_id));
  const checkFor = (hostId: string): FwHostCheck | undefined => check?.data.hosts.find((h) => h.host_id === hostId);
  // The reading found another deviation than the list knows (the server keeps what it found): read the object again, so list, tab and plan agree.
  const driftMismatch = check?.data.hosts.some((c) => {
    const known = object.deployments.find((d) => d.host_id === c.host_id);
    return known !== undefined && known.status === "success" && (c.drift ?? []).join("+") !== (known.drift_fields ?? []).join("+");
  }) ?? false;
  useEffect(() => { if (driftMismatch) void onChanged(); }, [driftMismatch, check]); // eslint-disable-line react-hooks/exhaustive-deps
  const checkIsCurrent = check !== null && check.key === selectedKey;
  const gated = checkIsCurrent ? check.data.hosts.filter((h) => selected.includes(h.host_id)) : [];
  const blocked = gated.some((h) => h.blocks.length > 0);
  const riskKeys = gated.flatMap((h) => h.risks.map((r) => `${h.host_id}:${r.code}`));
  const allTicked = riskKeys.every((k) => ticked.includes(k));
  const riskCodes = [...new Set(gated.flatMap((h) => h.risks.map((r) => r.code)))];
  const needsApproval = approval.requires(selected, "accounts");
  const canDeploy = !!plan?.can_deploy && selected.length > 0 && checkIsCurrent && !blocked && allTicked && !busy && !lacksDeploy && pending.length === 0;

  function toggleHost(id: string) {
    setExcluded((cur) => (cur.includes(id) ? cur.filter((x) => x !== id) : [...cur, id]));
    setCheck(null);
  }

  async function deploy() {
    setBusy(true); setError(null); setNotice(null);
    try {
      const fresh = await calls.preview(object.id, wave);
      const out = await approval.guard(() => calls.deploy(object.id, { preview_token: fresh.token, host_ids: wave, acknowledged_risks: riskCodes, comment: comment.trim() || undefined }));
      if (out.pending) return;
      toast.show(t("accounts.rollout.deployed", { name }), "success");
      setStartedHere((cur) => [...new Set([...cur, ...selected])]);
      setTicked([]); setComment("");
      await onChanged();
    } catch (e) {
      setError(errorMessage(e, "accounts.rollout.deployFailed"));
      await load();
    } finally { if (active.current) setBusy(false); }
  }

  async function confirmRollout() {
    setBusy(true); setError(null);
    try {
      await calls.confirm(object.id);
      toast.show(t("accounts.rollout.confirmed"), "success");
      await onChanged();
    } catch (e) { setError(errorMessage(e, "accounts.rollout.confirmFailed")); await onChanged(); }
    finally { if (active.current) setBusy(false); }
  }

  async function removeFrom(h: FwPreviewHost) {
    if (!plan || !(await confirmAction(t("accounts.rollout.removeConfirm", { name, host: h.host_name }), { danger: true }))) return;
    setBusy(true); setError(null); setNotice(null);
    try {
      const out = await approval.guard(() => risk.run((ack) => calls.remove(object.id, h.host_id, { preview_token: plan.token, acknowledged_risks: ack }), { host: h.host_name, name }));
      if (!out.pending && out.value.ok) setNotice(t("accounts.rollout.removed", { host: h.host_name }));
    } catch (e) { setError(errorMessage(e, "accounts.rollout.actionFailed")); }
    finally { if (active.current) setBusy(false); await onChanged(); await load(); }
  }

  async function retryRollback(h: FwPreviewHost) {
    if (!(await confirmAction(t("accounts.rollout.retryConfirm", { host: h.host_name })))) return;
    setBusy(true); setError(null); setNotice(null);
    try { await calls.retry(object.id, h.host_id); setNotice(t("accounts.rollout.rollbackDone", { host: h.host_name })); }
    catch (e) { setError(errorMessage(e, "accounts.rollout.actionFailed")); }
    finally { if (active.current) setBusy(false); await onChanged(); await load(); }
  }

  async function release(h: FwPreviewHost) {
    if (!(await confirmAction(t("accounts.rollout.releaseConfirm", { name, host: h.host_name })))) return;
    setBusy(true); setError(null); setNotice(null);
    try { await calls.release(object.id, h.host_id); setNotice(t("accounts.rollout.released", { host: h.host_name })); }
    catch (e) { setError(errorMessage(e, "accounts.rollout.actionFailed")); }
    finally { if (active.current) setBusy(false); await onChanged(); await load(); }
  }

  const retained = (plan?.hosts ?? []).filter((h) => h.action === "retained");
  const targets = (plan?.hosts ?? []).filter((h) => h.action !== "retained");
  const lockText = t("accounts.lock.deploy");

  if (loading && !plan) return <Loading>{t("common.loading")}</Loading>;
  return (
    <div className="space-y-5">
      {risk.dialog}
      <ApprovalBadge kind={kind === "account" ? "fw_account" : "fw_group"} id={object.id} hint />
      {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
      {notice && <p role="status" className="rounded-lg bg-emerald-50 p-3 text-sm text-emerald-800">{notice}</p>}

      {pending.length > 0 && (
        <section aria-label={t("accounts.rollout.pendingTitle")} className="rounded-xl border border-[rgb(var(--tone-warning-border))] bg-[rgb(var(--tone-warning-bg))] p-4 text-[rgb(var(--tone-warning-text))]">
          <p className="flex items-center gap-2 font-medium"><Clock size={16} aria-hidden="true" />{t("accounts.rollout.pendingTitle")}</p>
          <ul className="mt-2 space-y-1 text-sm">
            {pending.map((d) => (
              <li key={d.host_id}><span className="font-medium break-all">{d.host_name}</span> {t("rules.expiresIn", { seconds: secondsUntil(d.revert_deadline, now) })}</li>
            ))}
          </ul>
          <p className="mt-2 text-sm">{kind === "account" ? (removing ? t("accounts.rollout.pendingHintAccountRemoval") : signInPossible ? t("accounts.rollout.pendingHintAccount") : t("accounts.rollout.pendingHintAccountNoLogin")) : t("accounts.rollout.pendingHintGroup")}</p>
          <PermissionLock missing={lacksDeploy} text={lockText} className="mt-3">
            <Button className="mt-3" variant="secondary" onClick={confirmRollout} disabled={busy || !!lacksDeploy} loading={busy}><ShieldCheck size={14} />{t("rules.confirm")}</Button>
          </PermissionLock>
        </section>
      )}

      {plan && plan.warnings.filter((w) => !(w.code === "blocked_open" && ownRollout)).map((w) => (
        <p key={w.code} className="rounded-lg bg-flame-50 p-3 text-sm text-flame-800">{t(`accounts.preview.${w.code}`)}</p>
      ))}

      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="flex items-center gap-1.5 text-sm text-slate-600">{t("accounts.rollout.basis")}<InfoTip text={t("accounts.rollout.basisInfo")} size={13} /></p>
        <Button variant="outline" onClick={() => runCheck(selected, actionable, unchanged)} disabled={checking || busy || selected.length + unchanged.length === 0} loading={checking}><RefreshCw size={14} />{t("accounts.rollout.check")}</Button>
      </div>

      {plan && targets.length === 0 && <p className="text-sm text-slate-500">{t("accounts.rollout.noTargets")}</p>}
      {actionable.length > 1 && <p className="text-xs text-slate-500">{t("accounts.rollout.waveHint")}</p>}

      <ul className="space-y-3">
        {targets.map((h) => {
          const c = checkFor(h.host_id);
          const included = selected.includes(h.host_id);
          const later = isActionable(h) && !included;
          return (
            <li key={h.host_id} className="rounded-xl border border-slate-200 p-3" data-testid={`rollout-host-${h.host_name}`}>
              <div className="flex flex-wrap items-center gap-2 text-sm">
                {isActionable(h) && actionable.length > 0 && (
                  <input type="checkbox" aria-label={t("accounts.rollout.includeHost", { host: h.host_name })} checked={included} onChange={() => toggleHost(h.host_id)} disabled={busy} />
                )}
                <strong className="break-all">{h.host_name}</strong>
                <Badge tone={isActionable(h) ? "info" : "neutral"}>{t(`accounts.rollout.action.${h.action}`)}</Badge>
                {later && <Badge tone="warning">{t("accounts.rollout.later")}</Badge>}
                {c?.takes_over && <Badge tone="warning">{t("accounts.rollout.takesOver")}</Badge>}
                {(c?.drift ?? h.drift ?? []).length > 0 && (
                  <Badge tone="warning" title={t("accounts.rollout.driftInfo")}>{t("accounts.rollout.drift", { fields: driftFields(c?.drift ?? h.drift ?? []) })}</Badge>
                )}
                {h.can_retry_rollback && (
                  <PermissionLock missing={lacksDeploy} text={lockText}>
                    <Button variant="secondary" disabled={busy || !!lacksDeploy} onClick={() => retryRollback(h)}>{t("review.retryRollback")}</Button>
                  </PermissionLock>
                )}
              </div>
              {h.message && <p className="mt-2 break-words text-sm text-red-700">{ts(h.message)}</p>}
              {c && !later && (
                <div className="mt-2 space-y-2">
                  {c.blocks.map((b) => <p key={b.code} role="alert" className="rounded-lg bg-red-50 p-2 text-sm text-red-700"><strong>{t("accounts.rollout.blocked")}</strong> {text("blocks", b)}</p>)}
                  {c.risks.map((r) => {
                    const key = `${h.host_id}:${r.code}`;
                    return (
                      <label key={key} className="flex items-start gap-2 rounded-lg border border-[rgb(var(--tone-warning-border))] bg-[rgb(var(--tone-warning-bg))] p-2 text-sm text-[rgb(var(--tone-warning-text))]">
                        <input type="checkbox" className="mt-1" checked={ticked.includes(key)} onChange={() => setTicked((cur) => (cur.includes(key) ? cur.filter((x) => x !== key) : [...cur, key]))} />
                        <span><AlertTriangle size={13} aria-hidden="true" className="mr-1 inline" /><strong>{t("accounts.rollout.risk")}</strong> {text("risks", r)}</span>
                      </label>
                    );
                  })}
                  {c.warnings.map((w) => <p key={w.code} className="rounded-lg bg-flame-50 p-2 text-sm text-flame-800">{text("warnings", w)}</p>)}
                  {shownChanges(c.changes).length > 0 && (
                    <table className="w-full table-fixed text-left text-xs">
                      <caption className="sr-only">{t("accounts.rollout.changes")}</caption>
                      <thead><tr className="text-slate-400"><th className="w-1/3">{t("review.colField")}</th><th>{t("review.colBefore")}</th><th>{t("review.colDraft")}</th></tr></thead>
                      <tbody>
                        {shownChanges(c.changes).map((ch) => (
                          <tr key={ch.field} className="border-t border-slate-100">
                            <td className="break-words py-2 pr-2">{fwFieldLabel(t, ch.field)}</td>
                            <td className="break-words pr-2 text-slate-500">{valueText(ch, "before")}</td>
                            <td className="break-words text-blue-800">{valueText(ch, "after")}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                  {c.access_after && kind === "account" && <AccessAfter access={c.access_after} />}
                </div>
              )}
              {h.action === "disabled" && <p className="mt-2 text-sm text-slate-500">{t("review.actionsRequireHost")} <Link className="text-sky-700 underline" href={`/hosts/${h.host_id}`}>{t("review.viewHost")}</Link></p>}
            </li>
          );
        })}
      </ul>

      {retained.length > 0 && (
        <section aria-label={t("accounts.rollout.retainedTitle")} className="space-y-2">
          <h3 className="flex items-center gap-1.5 text-sm font-medium text-slate-700">{t("accounts.rollout.retainedTitle")}<InfoTip text={t("accounts.rollout.retainedInfo")} size={13} /></h3>
          <ul className="space-y-2">
            {retained.map((h) => (
              <li key={h.host_id} className="flex flex-wrap items-center gap-2 rounded-xl border border-slate-200 p-3 text-sm">
                <strong className="break-all">{h.host_name}</strong>
                <Badge tone="neutral">{t("accounts.rollout.action.retained")}</Badge>
                {h.message && <span className="break-words text-slate-500">{ts(h.message)}</span>}
                <span className="ml-auto flex flex-wrap gap-2">
                  {h.can_remove && (
                    <PermissionLock missing={lacksDeploy} text={lockText}>
                      <Button variant="danger" disabled={busy || !!lacksDeploy} onClick={() => removeFrom(h)}>{t("review.removeFromHost")}</Button>
                    </PermissionLock>
                  )}
                  {h.can_retry_rollback && (
                    <PermissionLock missing={lacksDeploy} text={lockText}>
                      <Button variant="secondary" disabled={busy || !!lacksDeploy} onClick={() => retryRollback(h)}>{t("review.retryRollback")}</Button>
                    </PermissionLock>
                  )}
                  {!h.can_retry_rollback && h.status !== "pending" && (
                    <PermissionLock missing={lacksDeploy} text={lockText}>
                      <Button variant="outline" disabled={busy || !!lacksDeploy} onClick={() => release(h)}>{t("accounts.rollout.release")}</Button>
                    </PermissionLock>
                  )}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}

      {plan && actionable.length > 0 && (
        <div className="space-y-2 border-t border-slate-100 pt-4">
          {!checkIsCurrent && selected.length > 0 && !checking && <p className="text-sm text-slate-500">{t("accounts.rollout.checkFirst")}</p>}
          {selected.length === 0 && <p className="text-sm text-slate-500">{t("accounts.rollout.noneSelected")}</p>}
          {blocked && <p role="alert" className="text-sm text-red-700">{t("accounts.rollout.blockedStops")}</p>}
          {!blocked && checkIsCurrent && !allTicked && <p className="text-sm text-amber-800">{t("accounts.rollout.risksFirst")}</p>}
          <div className="max-w-md">
            <Input aria-label={t("accounts.rollout.comment")} placeholder={t("accounts.rollout.comment")} maxLength={500} value={comment} onChange={(e) => setComment(e.target.value)} />
          </div>
          <PermissionLock missing={lacksDeploy} text={lockText}>
            <Button onClick={deploy} disabled={!canDeploy} loading={busy}>
              <Rocket size={14} />{busy ? t(needsApproval ? "approvals.requesting" : "review.pushing") : t(needsApproval ? "approvals.requestButton" : "accounts.rollout.deploy")}
            </Button>
          </PermissionLock>
          <p className="flex items-center gap-1.5 text-xs text-slate-500"><CheckCircle2 size={13} aria-hidden="true" />{t("accounts.rollout.windowHint")}</p>
        </div>
      )}
    </div>
  );
}
