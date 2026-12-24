"use client";

import { useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { Input, Label, Select } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { api } from "@/lib/api";
import { CADENCES, Cadence, emptySchedule, hourText, parseRecipients, ReportKind, ReportSchedule, ReportSchedules, ReportScheduleWrite, weekdayName, withCadence } from "@/lib/reports";

/**
 * Plan or change a scheduled report (1.47, A-8). The kinds the account may not read are listed but cannot be chosen (the server refuses them as well). An account with
 * settings.write types the recipients and may narrow the report to a device group; any other account picks from the notification recipients. The send time is in UTC, said
 * on the field. Saving changes OPNexus's own record only; the mail is built and sent when the slot is due, with the rights the account holds THEN.
 */
export function ScheduleDialog({ options, schedule, onClose, onSaved }: { options: ReportSchedules; schedule: ReportSchedule | null; onClose: () => void; onSaved: () => void }) {
  const { t, locale, errorMessage } = useLanguage();
  const firstAllowed = (options.kinds.find((k) => k.allowed)?.kind ?? "changes") as ReportKind;
  const [value, setValue] = useState<ReportScheduleWrite>(() => schedule
    ? { name: schedule.name, kind: schedule.kind, cadence: schedule.cadence, weekday: schedule.weekday, day_of_month: schedule.day_of_month, hour_utc: schedule.hour_utc,
        recipients: schedule.recipients, language: schedule.language, group_id: schedule.group_id, enabled: schedule.enabled, expected_version: schedule.version }
    : { ...emptySchedule(firstAllowed), recipients: options.may_enter_recipients ? [] : options.known_recipients.slice(0, 1) });
  const [typed, setTyped] = useState(() => value.recipients.join("\n"));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const set = (patch: Partial<ReportScheduleWrite>) => setValue((v) => ({ ...v, ...patch }));
  const recipients = options.may_enter_recipients ? parseRecipients(typed) : value.recipients;
  const valid = value.name.trim() !== "" && recipients.length > 0 && recipients.length <= options.max_recipients;

  async function save() {
    setBusy(true); setError(null);
    try {
      const body = { ...value, name: value.name.trim(), recipients };
      if (schedule) await api.updateReportSchedule(schedule.id, body); else await api.createReportSchedule(body);
      onSaved();
    } catch (e) {
      setError(errorMessage(e, "reports.form.saveFailed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal title={schedule ? t("reports.form.titleEdit") : t("reports.form.titleNew")} onClose={onClose}>
      <div className="space-y-4">
        <div>
          <Label htmlFor="report-name">{t("reports.form.name")}</Label>
          <Input id="report-name" value={value.name} maxLength={120} onChange={(e) => set({ name: e.target.value })} aria-required />
        </div>
        <div>
          <Label htmlFor="report-kind">{t("reports.form.kind")}</Label>
          <Select id="report-kind" value={value.kind} onChange={(e) => set({ kind: e.target.value as ReportKind })}>
            {options.kinds.map((k) => (
              <option key={k.kind} value={k.kind} disabled={!k.allowed && k.kind !== value.kind}>{t(`reports.kind.${k.kind}`)}{k.allowed ? "" : ` (${t("reports.form.kindLocked")})`}</option>
            ))}
          </Select>
          {options.kinds.find((k) => k.kind === value.kind && !k.allowed) && <p className="mt-1 text-xs text-slate-500">{t("reports.form.kindLockedHint", { permission: options.kinds.find((k) => k.kind === value.kind)!.right })}</p>}
        </div>
        <div className="grid gap-3 sm:grid-cols-3">
          <div>
            <Label htmlFor="report-cadence">{t("reports.form.cadence")}</Label>
            <Select id="report-cadence" value={value.cadence} onChange={(e) => setValue((v) => withCadence(v, e.target.value as Cadence))}>
              {CADENCES.map((c) => <option key={c} value={c}>{t(`reports.cadence.${c}`)}</option>)}
            </Select>
          </div>
          {value.cadence === "weekly" && (
            <div>
              <Label htmlFor="report-weekday">{t("reports.form.weekday")}</Label>
              <Select id="report-weekday" value={String(value.weekday ?? 0)} onChange={(e) => set({ weekday: Number(e.target.value) })}>
                {[0, 1, 2, 3, 4, 5, 6].map((d) => <option key={d} value={d}>{weekdayName(locale, d)}</option>)}
              </Select>
            </div>
          )}
          {value.cadence === "monthly" && (
            <div>
              <Label htmlFor="report-day">{t("reports.form.dayOfMonth")}</Label>
              <Select id="report-day" value={String(value.day_of_month ?? 1)} onChange={(e) => set({ day_of_month: Number(e.target.value) })}>
                {Array.from({ length: 28 }, (_, i) => i + 1).map((d) => <option key={d} value={d}>{d}</option>)}
              </Select>
            </div>
          )}
          <div>
            <Label htmlFor="report-hour">{t("reports.form.hour")}</Label>
            <Select id="report-hour" value={String(value.hour_utc)} onChange={(e) => set({ hour_utc: Number(e.target.value) })}>
              {Array.from({ length: 24 }, (_, h) => h).map((h) => <option key={h} value={h}>{hourText(h)}</option>)}
            </Select>
          </div>
        </div>
        <div>
          {options.may_enter_recipients ? (
            <>
              <Label htmlFor="report-recipients">{t("reports.form.recipients")}</Label>
              <textarea id="report-recipients" rows={3} value={typed} onChange={(e) => setTyped(e.target.value)} aria-required
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 shadow-sm focus:border-brand-500 focus:outline-none focus:ring-1 focus:ring-brand-500" />
              <p className="mt-1 text-xs text-slate-500">{t("reports.form.recipientsHint", { max: options.max_recipients })}</p>
            </>
          ) : (
            <fieldset>
              <legend className="mb-1 block text-sm font-medium text-slate-700">{t("reports.form.recipients")}</legend>
              {options.known_recipients.length === 0 ? (
                <p className="text-sm text-slate-600">{t("reports.form.noKnownRecipients")}</p>
              ) : (
                <div className="space-y-1">
                  {options.known_recipients.map((address) => (
                    <label key={address} className="flex items-center gap-2 text-sm text-slate-700">
                      <input type="checkbox" checked={value.recipients.includes(address)}
                        onChange={(e) => set({ recipients: e.target.checked ? [...value.recipients, address] : value.recipients.filter((r) => r !== address) })} />
                      <span className="break-all">{address}</span>
                    </label>
                  ))}
                  <p className="text-xs text-slate-500">{t("reports.form.recipientsKnownHint")}</p>
                </div>
              )}
            </fieldset>
          )}
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          <div>
            <Label htmlFor="report-language">{t("reports.form.language")}</Label>
            <Select id="report-language" value={value.language} onChange={(e) => set({ language: e.target.value as "en" | "de" })}>
              <option value="en">English</option>
              <option value="de">Deutsch</option>
            </Select>
          </div>
          {options.may_enter_recipients && (
            <div>
              <Label htmlFor="report-group">{t("reports.form.group")}</Label>
              <Select id="report-group" value={value.group_id ?? ""} onChange={(e) => set({ group_id: e.target.value || null })}>
                <option value="">{t("reports.form.allFirewalls")}</option>
                {options.groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
              </Select>
            </div>
          )}
        </div>
        <label className="flex items-center gap-2 text-sm text-slate-700">
          <input type="checkbox" checked={value.enabled} onChange={(e) => set({ enabled: e.target.checked })} />{t("reports.form.enabled")}
        </label>
        <p className="text-xs text-slate-500">{t("reports.form.rightsNote")}</p>
        {error && <p role="alert" className="text-sm text-[rgb(var(--tone-danger-text))]">{error}</p>}
        <div className="flex flex-wrap justify-end gap-2">
          <Button variant="ghost" onClick={onClose}>{t("reports.form.cancel")}</Button>
          <Button onClick={save} loading={busy} disabled={busy || !valid}>{t("reports.form.save")}</Button>
        </div>
      </div>
    </Modal>
  );
}
