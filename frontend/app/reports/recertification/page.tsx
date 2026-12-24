"use client";

import { Download, Printer } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { PrintHeader, usePrintLight } from "@/components/PrintSheet";
import { ReportsFrame } from "@/components/reports/ReportsFrame";
import { Button } from "@/components/ui/Button";
import { Select } from "@/components/ui/Field";
import { api, ApiError, LifecycleFilter, LifecycleReport } from "@/lib/api";

const FILTERS: LifecycleFilter[] = ["review_due", "review_overdue", "expiring", "expired", "problem", "no_owner", "all"];

/**
 * Rule recertification as a print view (1.47, A-8): the rules that are due for review (or another filter), with owner, ticket, review date, last review and expiry. The same data as
 * the lifecycle tab of the rules page and the scheduled mail; "Print as PDF" is the print dialog of the browser. Read only, `policy.read`.
 */
export default function RecertificationReportPage() {
  return <ReportsFrame active="recertification">{(allowed) => <Report allowed={allowed} />}</ReportsFrame>;
}

function Report({ allowed }: { allowed: boolean }) {
  const { t, locale, errorMessage } = useLanguage();
  const [filter, setFilter] = useState<LifecycleFilter>("review_due");
  const [report, setReport] = useState<LifecycleReport | null>(null);
  const [off, setOff] = useState(false);
  // Is the rule lifecycle on? Asked first, so a switched-off feature is a quiet message and not a request that fails (the browser logs every 409 as an error).
  // Without the right to read the governance settings the report itself answers.
  const [lifecycle, setLifecycle] = useState<"unknown" | "on" | "off">("unknown");
  const [error, setError] = useState<string | null>(null);
  const [csvBusy, setCsvBusy] = useState(false);
  // The report is "as of" the moment it was asked for; it does not move while the page stays open.
  const [asked, setAsked] = useState(() => new Date());
  usePrintLight();

  useEffect(() => {
    if (!allowed) return;
    api.getGovernance().then((g) => setLifecycle(g.rule_lifecycle_enabled === false ? "off" : "on")).catch(() => setLifecycle("on"));
  }, [allowed]);

  const load = useCallback(() => {
    if (lifecycle === "off") { setOff(true); setReport(null); setError(null); return; }
    api.ruleLifecycleReport(filter)
      .then((r) => { setReport(r); setOff(false); setError(null); setAsked(new Date()); })
      .catch((e) => {
        if (e instanceof ApiError && e.code === "RULE_LIFECYCLE_DISABLED") { setOff(true); setReport(null); setError(null); } else setError(errorMessage(e, "reports.recertification.loadFailed"));
      });
  }, [filter, errorMessage, lifecycle]);
  useEffect(() => { if (allowed && lifecycle !== "unknown") load(); }, [allowed, lifecycle, load]);

  async function csv() {
    setCsvBusy(true);
    try {
      const { blob, filename } = await api.ruleLifecycleCsv(filter);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a"); a.href = url; a.download = filename; a.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) { setError(errorMessage(e, "reports.csvFailed")); } finally { setCsvBusy(false); }
  }

  const day = (value: string | null) => (value ? new Date(`${value}T12:00:00`).toLocaleDateString(locale) : "—");
  const instant = (value: string | null) => (value ? new Date(value).toLocaleString(locale, { dateStyle: "short", timeStyle: "short" }) : "—");
  if (!allowed) return null;
  return (
    <div className="print-sheet">
      <PrintHeader title={t("reports.recertification.title")} scope={t(`reports.recertification.filter.${filter}`)} asked={asked} />
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3 print:hidden">
        <div className="min-w-[14rem]">
          <label htmlFor="recert-filter" className="mb-1 block text-sm font-medium text-slate-700">{t("reports.recertification.filterLabel")}</label>
          <Select id="recert-filter" value={filter} onChange={(e) => setFilter(e.target.value as LifecycleFilter)}>
            {FILTERS.map((f) => <option key={f} value={f}>{t(`reports.recertification.filter.${f}`)}{report?.counts ? ` (${report.counts[f] ?? 0})` : ""}</option>)}
          </Select>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button variant="outline" disabled={!report || csvBusy} loading={csvBusy} onClick={csv}><Download size={14} />{t("reports.csv")}</Button>
          <Button disabled={!report} onClick={() => window.print()}><Printer size={14} />{t("reports.print.button")}</Button>
        </div>
      </div>
      {off && <p role="status" className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-700">{t("reports.recertification.off")}</p>}
      {error && <p role="alert" className="mb-3 text-sm text-[rgb(var(--tone-danger-text))]">{error}</p>}
      {!report && !off && !error && <p className="text-slate-500">{t("common.loading")}</p>}
      {report && (
        <>
          <p className="mb-2 text-sm font-medium text-slate-900">{t("reports.recertification.count", { count: report.total })}</p>
          {report.items.length === 0 ? <p className="text-sm text-slate-600">{t("reports.recertification.none")}</p> : (
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-300 text-xs uppercase tracking-wide text-slate-500">
                <tr>
                  <th className="py-2 pr-2 font-medium">{t("ruleLifecycle.report.col.rule")}</th>
                  <th className="py-2 pr-2 font-medium">{t("ruleLifecycle.report.col.owner")}</th>
                  <th className="py-2 pr-2 font-medium">{t("ruleLifecycle.report.col.ticket")}</th>
                  <th className="py-2 pr-2 font-medium">{t("ruleLifecycle.report.col.reviewOn")}</th>
                  <th className="py-2 pr-2 font-medium">{t("ruleLifecycle.report.col.reviewed")}</th>
                  <th className="py-2 pr-2 font-medium">{t("ruleLifecycle.report.col.expires")}</th>
                  <th className="py-2 font-medium">{t("ruleLifecycle.report.col.state")}</th>
                </tr>
              </thead>
              <tbody>
                {report.items.map((i) => (
                  <tr key={i.rule_id} className="border-b border-slate-100 align-top">
                    <td className="py-1.5 pr-2"><span className="font-medium text-slate-900">{i.description}</span><span className="block text-xs text-slate-500">{i.interface}{i.targets.length > 0 ? ` · ${i.targets.join(", ")}` : ""}</span></td>
                    <td className="py-1.5 pr-2">{i.owner || "—"}</td>
                    <td className="py-1.5 pr-2">{i.ticket || "—"}</td>
                    <td className="py-1.5 pr-2 whitespace-nowrap">{day(i.review_on)}{i.review_state === "overdue" || i.review_state === "due" ? <span className="block text-xs">{t(`ruleLifecycle.report.review.${i.review_state}`)}</span> : null}</td>
                    <td className="py-1.5 pr-2">{instant(i.reviewed_at)}{i.reviewed_by ? <span className="block text-xs text-slate-500">{i.reviewed_by}</span> : null}</td>
                    <td className="py-1.5 pr-2">{instant(i.expires_at)}</td>
                    <td className="py-1.5">{i.expiry_state === "none" ? "—" : t(`ruleLifecycle.state.${i.expiry_state}`)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}
    </div>
  );
}
