"use client";

import Link from "next/link";
import { CalendarClock, Pencil, Plus, Power, Send, Trash2 } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { ReportsFrame } from "@/components/reports/ReportsFrame";
import { ScheduleDialog } from "@/components/reports/ScheduleDialog";
import { Badge, BadgeTone } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { useConfirm } from "@/components/ui/Confirm";
import { Column, DataTable } from "@/components/ui/DataTable";
import { EmptyState } from "@/components/ui/EmptyState";
import { Loading } from "@/components/ui/Loading";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { useToast } from "@/components/ui/Toast";
import { api } from "@/lib/api";
import { hourText, reasonKey, ReportSchedule, ReportSchedules, ReportScheduleWrite, weekdayName } from "@/lib/reports";

/**
 * Reports, schedules (1.47, A-8): the report e-mails that are planned, one row each, and the dialog to plan or change one. Reading needs `reports.read` (the rows hold
 * recipient addresses), planning `reports.plan`. The rights of the account that planned a report are checked again when the mail is due; a report that was not sent says why.
 */
export default function ReportsPage() {
  const missing = useMissingPermission("reports.plan");
  return (
    <ReportsFrame active="schedules">
      {(allowed) => <Schedules allowed={allowed} lockedPlan={missing !== null} />}
    </ReportsFrame>
  );
}

const STATUS_TONE: Record<string, BadgeTone> = { sent: "success", skipped: "warning", failed: "danger", sending: "info" };

function Schedules({ allowed, lockedPlan }: { allowed: boolean; lockedPlan: boolean }) {
  const { t, locale, errorMessage } = useLanguage();
  const toast = useToast();
  const confirmAction = useConfirm();
  const [data, setData] = useState<ReportSchedules | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [dialog, setDialog] = useState<{ schedule: ReportSchedule | null } | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  const load = useCallback(() => {
    api.listReportSchedules().then((d) => { setData(d); setError(null); }).catch((e) => setError(errorMessage(e, "reports.loadFailed")));
  }, [errorMessage]);
  useEffect(() => { if (allowed) load(); }, [allowed, load]);

  const when = (iso: string | null) => (iso ? new Date(iso).toLocaleString(locale, { dateStyle: "short", timeStyle: "short" }) : "");
  const rhythm = (s: ReportSchedule) => s.cadence === "daily" ? t("reports.rhythm.daily", { hour: hourText(s.hour_utc) })
    : s.cadence === "weekly" ? t("reports.rhythm.weekly", { day: weekdayName(locale, s.weekday ?? 0), hour: hourText(s.hour_utc) })
    : t("reports.rhythm.monthly", { day: s.day_of_month ?? 1, hour: hourText(s.hour_utc) });

  async function sendNow(s: ReportSchedule) {
    if (!(await confirmAction(t("reports.sendConfirm", { name: s.name, count: s.recipients.length }), { confirmLabel: t("reports.action.send") }))) return;
    setBusy(s.id);
    try {
      const done = await api.sendReportNow(s.id);
      toast.show(t(`reports.sendResult.${done.outcome}`), done.outcome === "sent" ? "success" : "danger");
      load();
    } catch (e) {
      setError(errorMessage(e, "reports.sendFailed"));
    } finally {
      setBusy(null);
    }
  }

  async function toggle(s: ReportSchedule) {
    setBusy(s.id);
    try {
      const body: ReportScheduleWrite = { name: s.name, kind: s.kind, cadence: s.cadence, weekday: s.weekday, day_of_month: s.day_of_month, hour_utc: s.hour_utc, recipients: s.recipients,
        language: s.language, group_id: s.group_id, enabled: !s.enabled, expected_version: s.version };
      await api.updateReportSchedule(s.id, body);
      load();
    } catch (e) {
      setError(errorMessage(e, "reports.saveFailed"));
    } finally {
      setBusy(null);
    }
  }

  async function remove(s: ReportSchedule) {
    if (!(await confirmAction(t("reports.deleteConfirm", { name: s.name }), { danger: true, confirmLabel: t("reports.action.delete") }))) return;
    setBusy(s.id);
    try {
      await api.deleteReportSchedule(s.id);
      load();
    } catch (e) {
      setError(errorMessage(e, "reports.deleteFailed"));
    } finally {
      setBusy(null);
    }
  }

  if (error && !data) return <div><p role="alert" className="text-sm text-[rgb(var(--tone-danger-text))]">{error}</p><Button variant="ghost" onClick={load}>{t("reports.retry")}</Button></div>;
  if (!data) return <Loading>{t("reports.loading")}</Loading>;

  const columns: Column<ReportSchedule>[] = [
    {
      key: "name", header: t("reports.table.name"), priority: "primary", isTitle: true, sortable: true, sortValue: (s) => s.name.toLowerCase(),
      cell: (s) => (
        <>
          <span className="break-words font-medium text-slate-900">{s.name}</span>
          <span className="block text-xs font-normal text-slate-500">{t(`reports.kind.${s.kind}`)}{s.group_name ? ` · ${s.group_name}` : ""}</span>
        </>
      ),
    },
    { key: "rhythm", header: t("reports.table.rhythm"), priority: "high", cell: (s) => <span>{rhythm(s)}<span className="block text-xs text-slate-500">{s.language === "de" ? "Deutsch" : "English"}</span></span> },
    { key: "recipients", header: t("reports.table.recipients"), priority: "medium", cell: (s) => <span className="break-all">{s.recipients.join(", ")}</span> },
    {
      key: "next", header: t("reports.table.next"), priority: "high", sortable: true, sortValue: (s) => (s.enabled ? Date.parse(s.next_run_at) : null),
      cell: (s) => (s.enabled ? when(s.next_run_at) : <Badge tone="neutral">{t("reports.off")}</Badge>),
    },
    {
      key: "last", header: t("reports.table.last"), priority: "high",
      cell: (s) => (s.last_status ? (
        <span className="flex flex-col items-start gap-0.5">
          <Badge tone={STATUS_TONE[s.last_status] ?? "neutral"}>{t(`reports.status.${s.last_status}`)}</Badge>
          <span className="text-xs text-slate-500">{when(s.last_run_at)}</span>
          {(s.last_status === "skipped" || s.last_status === "failed") && <span className="text-xs text-slate-700">{t(`reports.reason.${reasonKey(s.last_reason)}`)}</span>}
        </span>
      ) : <span className="text-slate-400">{t("reports.neverSent")}</span>),
    },
  ];

  const mayPlan = !lockedPlan;
  return (
    <div className="space-y-4">
      {!data.smtp_configured && (
        <p role="status" className="rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-sm text-amber-900">
          {t("reports.noSmtp")} <Link href="/settings/notifications" className="underline">{t("reports.noSmtpLink")}</Link>
        </p>
      )}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm text-slate-600">{t("reports.count", { count: data.items.length, max: data.max_schedules })}</p>
        <PermissionLock missing={mayPlan ? null : "reports.plan"} text={t("reports.noPlan")}>
          <Button disabled={!mayPlan} onClick={() => setDialog({ schedule: null })}><Plus size={14} />{t("reports.new")}</Button>
        </PermissionLock>
      </div>
      {error && <p role="alert" className="text-sm text-[rgb(var(--tone-danger-text))]">{error}</p>}
      <DataTable
        label={t("reports.table.label")}
        rows={data.items}
        rowKey={(s) => s.id}
        columns={columns}
        mobile="cards"
        empty={<EmptyState icon={CalendarClock} title={t("reports.empty")} />}
        actions={mayPlan ? (s) => [
          { key: "edit", label: t("reports.action.edit"), icon: Pencil, onSelect: () => setDialog({ schedule: s }), disabled: busy === s.id },
          // Without e-mail the action is a link to the place that fixes it, and its words say why (a greyed icon says nothing).
          data.smtp_configured
            ? { key: "send", label: t("reports.action.send"), icon: Send, onSelect: () => void sendNow(s), disabled: busy === s.id }
            : { key: "send", label: t("reports.action.sendNoSmtp"), icon: Send, href: "/settings/notifications" },
          { key: "toggle", label: s.enabled ? t("reports.action.switchOff") : t("reports.action.switchOn"), icon: Power, onSelect: () => void toggle(s), disabled: busy === s.id },
          { key: "delete", label: t("reports.action.delete"), icon: Trash2, tone: "danger", onSelect: () => void remove(s), disabled: busy === s.id },
        ] : undefined}
      />
      <p className="text-xs text-slate-500">
        {t("reports.otherViews")} <Link href="/audit/report" className="underline">{t("reports.kind.changes")}</Link>, <Link href="/security/report" className="underline">{t("reports.kind.security")}</Link>
      </p>
      {dialog && <ScheduleDialog options={data} schedule={dialog.schedule} onClose={() => setDialog(null)} onSaved={() => { setDialog(null); load(); }} />}
    </div>
  );
}
