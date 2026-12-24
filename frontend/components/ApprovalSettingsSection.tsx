"use client";

import { AlertTriangle } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { useConfirm } from "@/components/ui/Confirm";
import { ConflictNotice } from "@/components/ui/ConflictNotice";
import { Input } from "@/components/ui/Field";
import { Collapsible } from "@/components/ui/Collapsible";
import { Loading } from "@/components/ui/Loading";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { InfoTip, Tooltip } from "@/components/ui/Tooltip";
import { api, ApiError, ApprovalMode, ApprovalSettings, Host } from "@/lib/api";
import { refreshApprovals } from "@/lib/approval";
import { APPROVAL_AREAS } from "@/lib/approvalAreas";
import { useEditConflict } from "@/lib/editConflict";
import { useCan, usePermissions } from "@/lib/usePermissions";
import { useDirty } from "@/lib/useDirty";
import { useUnsavedGuard } from "@/lib/unsavedGuard";

export const MIN_EXPIRY_HOURS = 1;
export const MAX_EXPIRY_HOURS = 720;
const MODES: ApprovalMode[] = ["off", "all", "selected"];

/** The kinds of change this server offers, in catalogue order (a server that does not send them offers none: the section is then not shown). */
function offered(cfg: ApprovalSettings): string[] {
  const available = new Set(cfg.available_areas ?? []);
  return APPROVAL_AREAS.filter((a) => available.has(a));
}

/** The offered kinds that are under the duty (positive view), in catalogue order. */
function underDuty(cfg: ApprovalSettings): string[] {
  const under = new Set(cfg.areas ?? []);
  return offered(cfg).filter((a) => under.has(a));
}

/**
 * Settings > Approvals (R18, DESIGN-APPROVAL 6 and 9.4; its own area of the settings page since 1.47): the duty off (the default), for all
 * firewalls, or for selected ones; for which kinds of change (Q-1; untick one and it is rolled out directly); whom it
 * applies to; whether the one approver of a small installation may approve their own request; how long a request stays valid. Saving sends the
 * version the form was loaded with (R23), so a change made in the meantime is reported instead of overwritten. Only `settings.write` changes
 * anything; whoever may read approvals sees the values. The server decides again.
 */
export function ApprovalSettingsSection() {
  const { t, errorMessage, locale } = useLanguage();
  const held = usePermissions();
  const writable = useCan("settings.write");
  const lacksWrite = useMissingPermission("settings.write");
  const confirmAction = useConfirm();
  const visible = held.loaded && (!held.known || held.permissions.has("approvals.read"));

  const [cfg, setCfg] = useState<ApprovalSettings | null>(null);
  const [hosts, setHosts] = useState<Host[]>([]);
  const [missing, setMissing] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [saving, setSaving] = useState(false);
  const { conflict, capture, clear } = useEditConflict();

  const [mode, setMode] = useState<ApprovalMode>("off");
  const [appliesTo, setAppliesTo] = useState<"everyone" | "non_approvers">("everyone");
  const [selfApproval, setSelfApproval] = useState(false);
  const [expiry, setExpiry] = useState("72");
  const [picked, setPicked] = useState<string[]>([]);
  const [filter, setFilter] = useState("");
  const [areas, setAreas] = useState<string[]>([]);

  const apply = useCallback((data: ApprovalSettings) => {
    clear();
    setCfg(data);
    setMode(data.mode);
    setAppliesTo(data.applies_to);
    setSelfApproval(data.allow_self_approval);
    setExpiry(String(data.expiry_hours));
    setPicked([...data.host_ids].sort());
    setAreas(underDuty(data));
  }, [clear]);

  useEffect(() => {
    if (!visible) return;
    let active = true;
    api.approvalSettings().then((data) => { if (active) apply(data); }).catch((e) => {
      // A server without approvals (or an account that may not read them) shows no section at all rather than an error box.
      const status = (e as { status?: number } | null)?.status;
      if (!active) return;
      if (status === 403 || status === 404) setMissing(true);
      else setError(errorMessage(e, "approvals.settings.loadFailed"));
    });
    api.listHosts().then((list) => { if (active) setHosts(list); }).catch(() => {});
    return () => { active = false; };
  }, [visible, apply, errorMessage]);

  const hours = Number(expiry);
  const hoursValid = Number.isInteger(hours) && hours >= MIN_EXPIRY_HOURS && hours <= MAX_EXPIRY_HOURS;
  const hasAreas = !!cfg && offered(cfg).length > 0;
  const payload = { mode, applies_to: appliesTo, allow_self_approval: selfApproval, expiry_hours: hoursValid ? hours : expiry, host_ids: picked, areas };
  const dirty = useDirty(payload, cfg);
  useUnsavedGuard(dirty);

  // A CARP partner of a picked firewall is included by the server; showing it as such keeps nobody from wondering why it asks too.
  const partnerOf = useMemo(() => {
    const clusters = new Set(hosts.filter((h) => picked.includes(h.id) && h.cluster_name).map((h) => h.cluster_name));
    return (h: Host) => !picked.includes(h.id) && !!h.cluster_name && clusters.has(h.cluster_name);
  }, [hosts, picked]);

  const shownHosts = hosts.filter((h) => !filter.trim() || h.name.toLowerCase().includes(filter.trim().toLowerCase()));
  const toggleArea = (area: string) => setAreas((prev) => (prev.includes(area) ? (prev.length > 1 ? prev.filter((x) => x !== area) : prev) : APPROVAL_AREAS.filter((a) => a === area || prev.includes(a))));
  const toggleHost = (id: string) => setPicked((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id].sort()));

  async function save(e: React.FormEvent) {
    e.preventDefault();
    if (!cfg || !hoursValid || saving) return;
    setError("");
    setNotice("");
    // Switching the duty off withdraws every open request: that is asked first, with the number the person can see in the navigation.
    if (mode === "off" && cfg.mode !== "off" && !(await confirmAction(t("approvals.settings.offConfirm"), { danger: true }))) return;
    // Taking a kind of change out of a duty that stays on is a weakening: it is asked once, and the administrators are told (the alarm is always on).
    const removed = hasAreas && cfg.mode !== "off" && mode !== "off" ? underDuty(cfg).filter((a) => !areas.includes(a)) : [];
    if (removed.length > 0 && !(await confirmAction(t("approvals.settings.areasRemoveConfirm", { areas: removed.map((a) => t(`approvals.settings.area.${a}`)).join(", ") }), { danger: true }))) return;
    setSaving(true);
    try {
      const data = await api.saveApprovalSettings({
        mode, applies_to: appliesTo, allow_self_approval: selfApproval, expiry_hours: hours, host_ids: picked, ...(hasAreas ? { areas } : {}), expected_version: cfg.version,
      });
      apply(data);
      setNotice(t("approvals.settings.saved"));
      void refreshApprovals();
    } catch (err) {
      const reason = err instanceof ApiError ? err.params?.reason : undefined;
      if (capture(err)) return;
      setError(reason === "none_left" || reason === "unknown_area" ? t(`approvals.settings.reason.${reason}`) : errorMessage(err, "common.saveFailed"));
    } finally {
      setSaving(false);
    }
  }

  if (!visible || missing) return null;

  const approvers = cfg?.approver_accounts ?? 0;
  return (
    <section id="approvals" className="scroll-mt-4 space-y-4 rounded-xl border border-slate-200 bg-white p-5">
      <h2 className="flex items-center gap-2 text-lg font-medium">{t("approvals.settings.title")}<InfoTip text={t("approvals.settings.intro")} /></h2>
      {!cfg && !error && <Loading>{t("common.loading")}</Loading>}
      {cfg && (
        <form onSubmit={save} className="space-y-4">
          <fieldset disabled={!writable} className="min-w-0 space-y-4">
            <fieldset className="space-y-2">
              <legend className="mb-1 text-sm font-medium text-slate-700">{t("approvals.settings.modeLabel")}</legend>
              <div role="radiogroup" aria-label={t("approvals.settings.modeLabel")} className="flex flex-wrap gap-3">
                {MODES.map((m) => (
                  <label key={m} className={`flex cursor-pointer items-center gap-2 rounded-lg border px-4 py-3 text-sm ${mode === m ? "border-sky-500 bg-sky-50 text-sky-700" : "border-slate-200"}`}>
                    <input type="radio" name="approval-mode" value={m} checked={mode === m} onChange={() => setMode(m)} />
                    {t(`approvals.settings.mode.${m}`)}
                  </label>
                ))}
              </div>
              <p className="text-xs text-slate-500">{t(`approvals.settings.modeHint.${mode}`)}</p>
            </fieldset>

            {mode === "selected" && (
              <div className="space-y-2 rounded-lg border border-slate-100 p-4">
                <p className="text-sm font-medium text-slate-700">{t("approvals.settings.hosts")}</p>
                <Input type="search" aria-label={t("approvals.settings.hostFilter")} placeholder={t("approvals.settings.hostFilter")} value={filter} onChange={(e) => setFilter(e.target.value)} />
                {hosts.length === 0
                  ? <p className="text-sm text-slate-500">{t("approvals.settings.noHosts")}</p>
                  : (
                    <ul className="max-h-64 divide-y divide-slate-100 overflow-y-auto rounded-lg border border-slate-200" aria-label={t("approvals.settings.hosts")}>
                      {shownHosts.map((h) => (
                        <li key={h.id}>
                          <label className="flex min-h-11 items-center gap-2 px-3 text-sm">
                            <input type="checkbox" checked={picked.includes(h.id) || partnerOf(h)} disabled={partnerOf(h)} onChange={() => toggleHost(h.id)} />
                            <span className="min-w-0 flex-1 break-words">{h.name}</span>
                            {partnerOf(h) && <span className="shrink-0 text-xs text-slate-500">{t("approvals.settings.partner", { cluster: h.cluster_name ?? "" })}</span>}
                          </label>
                        </li>
                      ))}
                    </ul>
                  )}
                <p className="text-xs text-slate-500">{picked.length === 0 ? t("approvals.settings.noneSelected") : t("approvals.settings.selectedCount", { count: picked.length })}</p>
              </div>
            )}

            {mode !== "off" && (
              <>
                {hasAreas && (
                  <div id="approval-areas" className="scroll-mt-4 rounded-lg border border-slate-100 p-4">
                    <Collapsible
                      title={`${t("approvals.settings.areasTitle")}: ${areas.length === offered(cfg).length ? t("approvals.settings.areasAll") : t("approvals.settings.areasSome", { count: areas.length, total: offered(cfg).length })}`}
                    >
                      <div className="space-y-2">
                        <p className="text-xs text-slate-500">{t("approvals.settings.areasHint")}</p>
                        <ul className="divide-y divide-slate-100 rounded-lg border border-slate-200" aria-label={t("approvals.settings.areasTitle")}>
                          {offered(cfg).map((a) => {
                            const last = areas.length === 1 && areas.includes(a);
                            return (
                              <li key={a} className="flex min-h-11 items-center gap-2 px-3 text-sm">
                                <label className="flex min-w-0 flex-1 items-center gap-2">
                                  <input type="checkbox" checked={areas.includes(a)} disabled={last} onChange={() => toggleArea(a)} />
                                  <span className="min-w-0 flex-1 break-words">{t(`approvals.settings.area.${a}`)}</span>
                                </label>
                                {last && <Tooltip content={t("approvals.settings.areasLastLocked")} focusable><span className="text-xs text-slate-500">{t("approvals.settings.areasLastLocked")}</span></Tooltip>}
                                <InfoTip text={t(`approvals.settings.areaHint.${a}`)} size={13} />
                              </li>
                            );
                          })}
                        </ul>
                        <p className="text-xs text-slate-500">{t("approvals.settings.areasFuture")}</p>
                        <p className="text-xs text-slate-500">{t("approvals.settings.areasRollouts")}</p>
                      </div>
                    </Collapsible>
                  </div>
                )}

                <div className="space-y-2">
                  <p className="text-sm font-medium text-slate-700">{t("approvals.settings.appliesToLabel")}</p>
                  <div role="radiogroup" aria-label={t("approvals.settings.appliesToLabel")} className="space-y-1">
                    {(["everyone", "non_approvers"] as const).map((v) => (
                      <label key={v} className="flex items-start gap-2 text-sm">
                        <input type="radio" name="approval-applies" className="mt-1" value={v} checked={appliesTo === v} onChange={() => setAppliesTo(v)} />
                        <span>{t(`approvals.settings.appliesTo.${v}`)}<span className="block text-xs text-slate-500">{t(`approvals.settings.appliesToHint.${v}`)}</span></span>
                      </label>
                    ))}
                  </div>
                </div>

                <div className="space-y-1">
                  <label className="flex items-center gap-2 text-sm font-medium">
                    <input type="checkbox" checked={selfApproval} onChange={(e) => setSelfApproval(e.target.checked)} />
                    {t("approvals.settings.selfApproval")}
                  </label>
                  <p className="text-xs text-slate-500">{t("approvals.settings.selfApprovalHint")}</p>
                  <p className="text-xs text-slate-600" data-testid="approver-accounts">
                    {t("approvals.settings.approvers", { count: approvers })}
                    {selfApproval && approvers > 1 && <> {t("approvals.settings.selfApprovalInactive")}</>}
                  </p>
                  {approvers === 0 && (
                    <p role="status" data-testid="approver-hint" className="flex flex-wrap items-center gap-2 rounded-lg bg-amber-50 p-3 text-sm text-amber-800">
                      <AlertTriangle size={16} aria-hidden="true" className="shrink-0" />
                      <span>{t("approvals.settings.noApprover")}</span>
                      <a href="#roles" className="font-medium underline">{t("approvals.settings.noApproverRoles")}</a>
                    </p>
                  )}
                  {approvers === 1 && appliesTo === "everyone" && !selfApproval && (
                    <p role="status" data-testid="approver-hint" className="flex flex-wrap items-center gap-2 rounded-lg bg-amber-50 p-3 text-sm text-amber-800">
                      <AlertTriangle size={16} aria-hidden="true" className="shrink-0" />
                      <span>{t("approvals.settings.singleApprover")}</span>
                      <Button type="button" variant="outline" onClick={() => setSelfApproval(true)} disabled={!writable}>{t("approvals.settings.singleApproverAllow")}</Button>
                      <span className="text-xs">{t("approvals.settings.singleApproverOr")}</span>
                    </p>
                  )}
                </div>

                <label className="block max-w-xs text-sm">
                  <span className="mb-1 block font-medium text-slate-700">{t("approvals.settings.expiry")}</span>
                  <Input type="number" aria-label={t("approvals.settings.expiry")} inputMode="numeric" min={MIN_EXPIRY_HOURS} max={MAX_EXPIRY_HOURS} step={1} value={expiry} aria-invalid={!hoursValid} onChange={(e) => setExpiry(e.target.value)} />
                  <span className={`mt-1 block text-xs ${hoursValid ? "text-slate-500" : "text-red-700"}`}>{t("approvals.settings.expiryHint", { min: MIN_EXPIRY_HOURS, max: MAX_EXPIRY_HOURS })}</span>
                </label>
              </>
            )}

            {conflict && <ConflictNotice conflict={conflict} onReload={async () => { setError(""); apply(await api.approvalSettings()); }} />}
            {cfg.updated_by && cfg.updated_at && <p className="text-xs text-slate-500">{t("approvals.settings.lastChange", { by: cfg.updated_by, at: new Date(cfg.updated_at).toLocaleString(locale) })}</p>}
            <div className="flex justify-end border-t border-slate-100 pt-4">
              <PermissionLock missing={lacksWrite} text={t("approvals.settings.needsWrite")}>
                <Button type="submit" disabled={saving || !dirty || !hoursValid}>{t("common.save")}</Button>
              </PermissionLock>
            </div>
          </fieldset>
        </form>
      )}
      {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
      {notice && <p role="status" className="text-sm text-emerald-700">{notice}</p>}
    </section>
  );
}
