"use client";

import { ApprovalBadge, useApproval } from "@/components/ApprovalRequestDialog";
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { Loading } from "@/components/ui/Loading";
import { Modal } from "@/components/ui/Modal";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { InfoTip } from "@/components/ui/Tooltip";
import { useToast } from "@/components/ui/Toast";
import { api, IdsFinding2, IdsPreview, IdsProfile, IdsTargetCheck } from "@/lib/api";
import { dropsTraffic, findingKey, reviewValue, rolloutState, visibleChanges } from "@/lib/ids";
import { useEffect, useState } from "react";
import { reviewActionClass } from "@/lib/firewallTwins";

/**
 * What the person sees before one firewall is written: the preview of the changes, the read-only check of that firewall (blocks stop the rollout, risks need a
 * tick each) and, when the firewall is switched from IDS to IPS, a step of its own (type the profile name, tick). The server checks all of it again.
 */
export function IdsReview({ profile, onClose, onChanged }: { profile: IdsProfile; onClose: () => void; onChanged: () => void }) {
  const { t, errorMessage } = useLanguage();
  const toast = useToast();
  const approval = useApproval({ onAsk: () => setBusy(false) });
  const lacksDeploy = useMissingPermission("ids.deploy");
  const [plan, setPlan] = useState<IdsPreview | null>(null);
  const [targets, setTargets] = useState<IdsTargetCheck | null>(null);
  const [checking, setChecking] = useState(true);
  const [hostId, setHostId] = useState<string | null>(null);
  const [ticked, setTicked] = useState<Set<string>>(new Set());
  const [typed, setTyped] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [reload, setReload] = useState(0);

  useEffect(() => {
    let active = true;
    setLoading(true); setError(null);
    api.previewIdsProfile(profile.id).then((p) => {
      if (!active) return;
      setPlan(p);
      setHostId((current) => current ?? p.hosts.find((h) => h.action === "create" || h.action === "update")?.host_id ?? null);
    }).catch((e) => { if (active) setError(errorMessage(e, "review.loadFailed")); }).finally(() => { if (active) setLoading(false); });
    // the live check of the firewall can take seconds: it runs next to the preview and has its own "checking" line, so the dialog shows the changes at once
    setChecking(true);
    api.idsTargetCheck(profile.id).then((c) => { if (active) setTargets(c); }).catch(() => { if (active) setTargets(null); }).finally(() => { if (active) setChecking(false); });
    return () => { active = false; };
  }, [profile.id, reload, errorMessage]);

  const row = plan?.hosts.find((h) => h.host_id === hostId);
  const check = targets?.hosts.find((h) => h.host_id === hostId);
  const state = rolloutState(check, ticked, typed, profile.name);
  const rollable = (plan?.hosts ?? []).filter((h) => h.action === "create" || h.action === "update");
  const changes = visibleChanges(t, row?.changes ?? []);
  const needsApproval = approval.requires(hostId ? [hostId] : undefined, "ids");
  const text = (kind: "preview" | "blocks" | "risks" | "warnings", f: IdsFinding2) => t(findingKey(kind, f.code), (f.params ?? {}) as Record<string, string | number>);

  function pick(id: string) { setHostId(id); setTicked(new Set()); setTyped(""); }
  function toggle(code: string) { setTicked((prev) => { const next = new Set(prev); if (next.has(code)) next.delete(code); else next.add(code); return next; }); }

  async function push() {
    if (!plan || !hostId) return;
    setBusy(true); setError(null);
    try {
      const out = await approval.guard(() => api.deployIdsProfile(profile.id, {
        host_id: hostId, preview_token: plan.token, acknowledged_risks: Array.from(ticked), ...(state.needsName ? { confirm_name: typed.trim() } : {}),
      }));
      if (out.pending) return;
      toast.show(t("ids.review.started", { name: profile.name }), "success");
      onChanged();
    } catch (e) { setError(errorMessage(e, "review.pushFailed")); setPlan(null); onChanged(); setReload((n) => n + 1); }
    finally { setBusy(false); }
  }

  return (
    <Modal title={t("ids.review.title")} onClose={() => { if (!busy) onClose(); }} wide>
      <p className="mb-3 font-medium text-slate-700">{profile.name}</p>
      <ApprovalBadge kind="ids_profile" id={profile.id} hint className="mb-3" />
      {loading && <Loading className="py-4">{t("common.loading")}</Loading>}
      {error && <p role="alert" className="mb-3 rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
      {busy && <p role="status" className="mb-3 rounded-lg bg-sky-50 p-3 text-sm text-sky-800" data-testid="ids-review-writing">{t("ids.review.writing")}</p>}
      {plan && (
        <div className="space-y-4">
          <p className="flex items-center gap-1.5 text-sm text-slate-500">{t("ids.review.oneAtATime")}<InfoTip text={t("ids.review.oneAtATimeInfo")} size={13} /></p>
          {plan.warnings.filter((w) => w.code !== "removal_leftovers").map((w) => <p key={w.code} className="rounded-lg bg-flame-50 p-3 text-sm text-flame-800">{text("preview", w)}</p>)}
          {rollable.length === 0 && <p className="text-sm text-slate-500">{t(plan.hosts.length === 0 ? "review.rule.noTargets" : "review.allInSync")}</p>}
          {rollable.length > 0 && (
            <fieldset className="space-y-1">
              <legend className="mb-1 text-sm font-medium text-slate-700">{t("ids.review.firewall")}</legend>
              {rollable.map((h) => (
                <label key={h.host_id} className="flex items-center gap-2 text-sm">
                  <input type="radio" name="ids-host" checked={hostId === h.host_id} onChange={() => pick(h.host_id)} />
                  <span>{h.host_name}</span><span className={reviewActionClass(h.action)}>{t(`review.actions.${h.action}`)}</span>
                </label>
              ))}
            </fieldset>
          )}
          {row && (
            <div className="rounded-xl border border-slate-200 p-3">
              {checking && <Loading className="mb-2 text-sm">{t("ids.review.checking")}</Loading>}
              {!checking && check?.status === "unavailable" && <p className="mb-2 text-sm text-flame-800">{t("ids.review.unavailable")}</p>}
              {check?.blocks.map((b) => <p key={b.code} role="alert" className="mb-2 rounded-lg bg-red-50 p-2 text-sm text-red-700">{text("blocks", b)}</p>)}
              {check?.warnings.map((w) => <p key={w.code} className="mb-2 rounded-lg bg-flame-50 p-2 text-sm text-flame-800">{text("warnings", w)}</p>)}
              {changes.length > 0 && (
                <table className="mb-2 w-full table-fixed text-left text-xs">
                  <thead><tr className="text-slate-400"><th className="w-1/3">{t("review.colField")}</th><th>{t("review.colBefore")}</th><th>{t("review.colDraft")}</th></tr></thead>
                  <tbody>{changes.map((c) => (
                    <tr key={c.field} className="border-t border-slate-100"><td className="break-words py-2 pr-2">{t(`ids.field.${c.field}`)}</td><td className="whitespace-pre-line break-words pr-2 text-slate-500">{reviewValue(t, c.field, c.before)}</td><td className="whitespace-pre-line break-words text-blue-800">{reviewValue(t, c.field, c.after)}</td></tr>
                  ))}</tbody>
                </table>
              )}
              {(check?.risks.length ?? 0) > 0 && (
                <fieldset className="space-y-2">
                  <legend className="mb-1 text-sm font-medium text-slate-700">{t("ids.review.risks")}</legend>
                  {check?.risks.map((r) => (
                    <label key={r.code} className="flex items-start gap-2 rounded-lg bg-flame-50 p-2 text-sm text-flame-800">
                      <input type="checkbox" className="mt-1" checked={ticked.has(r.code)} onChange={() => toggle(r.code)} />
                      <span>{text("risks", r)}</span>
                    </label>
                  ))}
                </fieldset>
              )}
              {state.needsName && (
                <div className="mt-3 rounded-lg border-2 border-red-300 p-3" data-testid="ids-ips-step">
                  <p className="text-sm font-medium text-red-700">{t("ids.review.ipsTitle")}</p>
                  <label className="mt-2 block text-sm text-slate-700">{t("ids.review.typeName", { name: profile.name })}
                    <input className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm" value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" />
                  </label>
                  {typed !== "" && !state.nameOk && <p className="mt-1 text-xs text-red-700">{t("ids.review.nameMismatch")}</p>}
                </div>
              )}
              {dropsTraffic(profile) && !state.needsName && <p className="mt-3 text-xs text-slate-500">{t("ids.review.dropsHint")}</p>}
            </div>
          )}
          {rollable.length > 0 && (
            <div className="space-y-2">
              <PermissionLock missing={lacksDeploy} text={t("ids.lock.deploy")}>
                <Button disabled={busy || loading || checking || !hostId || !state.ready || !!lacksDeploy || !plan.can_deploy} onClick={push} loading={busy}>
                  {busy ? t(needsApproval ? "approvals.requesting" : "review.pushing") : t(needsApproval ? "approvals.requestButton" : "review.deployNow")}
                </Button>
              </PermissionLock>
              {state.unticked.length > 0 && <p className="text-xs text-slate-500">{t("ids.review.tickFirst", { count: state.unticked.length })}</p>}
              <p className="flex items-center gap-1.5 text-xs text-slate-500">{t("ids.review.watchShort", { seconds: profile.observe_seconds })}<InfoTip text={t("ids.review.watchInfo")} size={13} /></p>
            </div>
          )}
        </div>
      )}
    </Modal>
  );
}
