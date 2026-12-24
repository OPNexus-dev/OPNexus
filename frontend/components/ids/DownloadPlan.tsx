"use client";

import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { useConfirm } from "@/components/ui/Confirm";
import { FieldGroup, Input, Select } from "@/components/ui/Field";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { useToast } from "@/components/ui/Toast";
import { InfoTip } from "@/components/ui/Tooltip";
import { api, IdsProfile, IdsProfileCreate, IdsSchedule } from "@/lib/api";
import { downloadSummary, formatClock, profileProblems, scheduleDefaults, scheduleManaged } from "@/lib/ids";
import type { IdsDownloadPlan, IdsHostProperties } from "@/lib/idsRollout";
import { useEffect, useState } from "react";

/** A number field while it is edited: an empty box stays empty (no value) instead of turning into 0, so a value can be typed anew. */
function numberOrEmpty(text: string): number | undefined {
  return text.trim() === "" ? undefined : Number(text);
}

const TOKEN_PATTERN = /^[\x21-\x7e]{8,512}$/;

/** The update time of the rule sets: the schedule the profile manages, what each firewall gets from it (the server computes the times) and the estimate of one run. */
export function DownloadPlanCard({ value, onChange, disabled, profile, firstHostId }: {
  value: IdsProfileCreate; onChange: (patch: Partial<IdsProfileCreate>) => void; disabled: boolean; profile: IdsProfile | null; firstHostId: string | null;
}) {
  const { t, locale } = useLanguage();
  const [plan, setPlan] = useState<IdsDownloadPlan | null>(null);
  const [properties, setProperties] = useState<IdsHostProperties["properties"] | null>(null);
  const schedule = value.schedule ?? {};
  const managed = scheduleManaged(schedule);
  const problems = profileProblems(value).filter((p) => p.field.startsWith("schedule."));
  const bad = (field: string) => problems.some((p) => p.field === `schedule.${field}`);
  const set = (patch: Partial<IdsSchedule>) => onChange({ schedule: { ...schedule, ...patch } });
  const profileId = profile?.id ?? null;
  const stamp = profile?.updated_at ?? null;

  useEffect(() => {
    if (!profileId) { setPlan(null); return; }
    let active = true;
    api.idsDownloadPlan(profileId).then((p) => { if (active) setPlan(p); }).catch(() => { if (active) setPlan(null); });
    return () => { active = false; };
  }, [profileId, stamp]);

  useEffect(() => {
    if (!managed || !firstHostId) { setProperties(null); return; }
    let active = true;
    api.idsHostProperties(firstHostId).then((r) => { if (active) setProperties(r.properties); }).catch(() => { if (active) setProperties(null); });
    return () => { active = false; };
  }, [managed, firstHostId]);

  const summary = plan && plan.managed ? downloadSummary(plan, locale) : null;
  const names = (properties ?? []).map((p) => p.name);
  const current = schedule.token_property ?? "";
  return (
    <section className="rounded-xl border border-slate-200 p-4" data-testid="ids-download-plan">
      <h2 className="mb-3 font-medium text-slate-900">{t("ids.plan.title")}</h2>
      <div className="space-y-3">
        <label className="flex items-center gap-2 text-sm text-slate-700">
          <input type="checkbox" checked={managed} disabled={disabled} onChange={(e) => onChange({ schedule: e.target.checked ? scheduleDefaults() : {} })} />
          <span>{t("ids.plan.manage")}</span><InfoTip text={t("ids.plan.manageInfo")} size={13} />
        </label>
        {!managed && <p className="text-xs text-slate-500">{t("ids.plan.notManaged")}</p>}
        {managed && (
          <div className="space-y-3">
            <label className="flex items-center gap-2 text-sm text-slate-700">
              <input type="checkbox" checked={schedule.enabled !== false} disabled={disabled} onChange={(e) => set({ enabled: e.target.checked })} />{t("ids.plan.enabled")}
            </label>
            <div className="grid gap-2 sm:grid-cols-2">
              <FieldGroup label={t("ids.plan.hour")}><Input type="number" min={0} max={23} value={schedule.hour ?? ""} disabled={disabled} aria-invalid={bad("hour")} onChange={(e) => set({ hour: numberOrEmpty(e.target.value) })} /></FieldGroup>
              <FieldGroup label={t("ids.plan.minute")}><Input type="number" min={0} max={59} value={schedule.minute ?? ""} disabled={disabled} aria-invalid={bad("minute")} onChange={(e) => set({ minute: numberOrEmpty(e.target.value) })} /></FieldGroup>
              <FieldGroup label={t("ids.plan.stagger")} hint={t("ids.plan.staggerInfo")}><Input type="number" min={0} max={120} value={schedule.stagger_minutes ?? ""} disabled={disabled} aria-invalid={bad("stagger_minutes")} onChange={(e) => set({ stagger_minutes: numberOrEmpty(e.target.value) })} /></FieldGroup>
              <FieldGroup label={t("ids.plan.canaryEarlier")} hint={t("ids.plan.canaryEarlierInfo")}><Input type="number" min={0} max={12} value={schedule.canary_earlier_hours ?? ""} disabled={disabled} aria-invalid={bad("canary_earlier_hours")} onChange={(e) => set({ canary_earlier_hours: numberOrEmpty(e.target.value) })} /></FieldGroup>
            </div>
            <FieldGroup label={t("ids.plan.tokenProperty")} hint={t("ids.plan.tokenPropertyInfo")}>
              {names.length > 0 ? (
                <Select value={current} disabled={disabled} onChange={(e) => set({ token_property: e.target.value || undefined })}>
                  <option value="">{t("ids.plan.noProperty")}</option>
                  {current && !names.includes(current) && <option value={current}>{current}</option>}
                  {names.map((n) => <option key={n} value={n}>{n}</option>)}
                </Select>
              ) : (
                <Input value={current} disabled={disabled} maxLength={80} aria-invalid={bad("token_property")} onChange={(e) => set({ token_property: e.target.value || undefined })} />
              )}
            </FieldGroup>
            {problems.length > 0 && <p role="alert" className="text-xs text-red-700">{t("ids.plan.invalid")}</p>}
          </div>
        )}
        {profileId && plan && plan.managed && (
          <div data-testid="ids-plan-times">
            <table className="w-full text-left text-sm">
              <caption className="sr-only">{t("ids.plan.tableCaption")}</caption>
              <thead className="text-xs uppercase text-slate-500"><tr><th scope="col" className="py-1 pr-3">{t("ids.plan.colFirewall")}</th><th scope="col" className="py-1 pr-3">{t("ids.plan.colTime")}</th><th scope="col" className="py-1">{t("ids.plan.colJob")}</th></tr></thead>
              <tbody>
                {plan.rows.map((row) => (
                  <tr key={row.host_id} className="border-t border-slate-100" data-testid={`ids-plan-row-${row.host_name}`}>
                    <td className="py-1 pr-3">{row.host_name}{row.canary && <Badge tone="info" className="ml-2">{t("ids.plan.canary")}</Badge>}</td>
                    <td className="py-1 pr-3 font-mono tabular-nums">{formatClock(row.hour, row.minute)}</td>
                    <td className="py-1 text-xs text-slate-500">{t(row.enabled ? "ids.plan.jobOn" : "ids.plan.jobOff")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {summary && <p className="mt-2 text-xs text-slate-500" data-testid="ids-plan-estimate">{t("ids.plan.estimate", { size: summary.size, count: summary.count })}</p>}
          </div>
        )}
        {profileId && JSON.stringify(schedule) !== JSON.stringify(profile?.schedule ?? {}) && <p className="text-xs text-slate-500">{t("ids.plan.saveToRefresh")}</p>}
        {!profileId && <p className="text-xs text-slate-500">{t("ids.plan.saveFirst")}</p>}
      </div>
    </section>
  );
}

/** The download token of the rule sources (write-only): typed once, saved, cleared from the field and never shown again. */
export function TokenCard({ profile, onProfile }: { profile: IdsProfile | null; onProfile: (p: IdsProfile) => void }) {
  const { t, errorMessage } = useLanguage();
  const confirmAction = useConfirm();
  const toast = useToast();
  const lacksWrite = useMissingPermission("ids.write");
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState<"save" | "forget" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const valid = TOKEN_PATTERN.test(token);
  const noProperty = !profile?.schedule?.token_property;           // without the name of the rule source property no source gets the token

  async function save() {
    if (!profile || !valid) return;
    setBusy("save"); setError(null);
    try {
      onProfile(await api.setIdsToken(profile.id, token));
      toast.show(t(noProperty ? "ids.token.savedNoProperty" : "ids.token.saved"), "success");
    } catch (e) { setError(errorMessage(e, "common.requestFailed")); }
    finally { setToken(""); setBusy(null); }
  }

  async function forget() {
    if (!profile || !(await confirmAction(t("ids.token.forgetAsk"), { danger: true }))) return;
    setBusy("forget"); setError(null);
    try {
      onProfile(await api.forgetIdsToken(profile.id));
      toast.show(t("ids.token.forgotten"), "success");
    } catch (e) { setError(errorMessage(e, "common.requestFailed")); }
    finally { setBusy(null); }
  }

  return (
    <section className="rounded-xl border border-slate-200 p-4" data-testid="ids-token">
      <h2 className="mb-3 flex items-center gap-1.5 font-medium text-slate-900">{t("ids.token.title")}<InfoTip text={t("ids.token.info")} size={13} /></h2>
      <div className="space-y-3">
        {!profile && <p className="text-xs text-slate-500">{t("ids.token.saveFirst")}</p>}
        {profile && (
          <>
            <p className="text-sm" data-testid="ids-token-state"><Badge tone={profile.token_set ? "success" : "neutral"}>{t(profile.token_set ? "ids.token.isSet" : "ids.token.notSet")}</Badge></p>
            {profile.token_set && noProperty && <p className="text-xs text-flame-800" data-testid="ids-token-noproperty">{t("ids.token.noProperty")}</p>}
            <FieldGroup label={t("ids.token.field")} hint={t("ids.token.fieldInfo")}>
              <Input type="password" value={token} autoComplete="new-password" spellCheck={false} maxLength={512} disabled={!!lacksWrite} aria-invalid={token !== "" && !valid} onChange={(e) => setToken(e.target.value)} />
            </FieldGroup>
            {token !== "" && !valid && <p className="text-xs text-red-700">{t("ids.token.invalid")}</p>}
            {error && <p role="alert" className="text-sm text-red-700">{error}</p>}
            <div className="flex flex-wrap gap-2">
              <PermissionLock missing={lacksWrite} text={t("ids.lock.write")}>
                <Button disabled={!!lacksWrite || !valid || busy !== null} loading={busy === "save"} onClick={() => void save()}>{t("ids.token.save")}</Button>
              </PermissionLock>
              {profile.token_set && (
                <PermissionLock missing={lacksWrite} text={t("ids.lock.write")}>
                  <Button variant="dangerSubtle" disabled={!!lacksWrite || busy !== null} loading={busy === "forget"} onClick={() => void forget()}>{t("ids.token.forget")}</Button>
                </PermissionLock>
              )}
            </div>
          </>
        )}
      </div>
    </section>
  );
}
