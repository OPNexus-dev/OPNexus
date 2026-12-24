"use client";

import { Printer } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { PrintHeader, usePrintLight } from "@/components/PrintSheet";
import { ReportsFrame } from "@/components/reports/ReportsFrame";
import { Button } from "@/components/ui/Button";
import { api } from "@/lib/api";
import { BaselineHostRow, BaselineOverview, deviatingSections, shownState } from "@/lib/baselines";

/**
 * Baseline deviation as a print view (1.47, A-8): one row per firewall with its state, the deviating areas with their level, when it was compared and who approved the baseline.
 * The same data as the Baselines overview and the scheduled mail (counts and area names, never a value); "Print as PDF" is the print dialog of the browser. Read only, `backups.read`.
 */
export default function BaselineReportPage() {
  return <ReportsFrame active="baselines">{(allowed) => <Report allowed={allowed} />}</ReportsFrame>;
}

function Report({ allowed }: { allowed: boolean }) {
  const { t, locale, errorMessage } = useLanguage();
  const [data, setData] = useState<BaselineOverview | null>(null);
  const [error, setError] = useState<string | null>(null);
  // The report is "as of" the moment it was asked for; it does not move while the page stays open.
  const [asked, setAsked] = useState(() => new Date());
  usePrintLight();

  const load = useCallback(() => {
    api.getBaselines().then((d) => { setData(d); setError(null); setAsked(new Date()); }).catch((e) => setError(errorMessage(e, "baselines.loadFailed")));
  }, [errorMessage]);
  useEffect(() => { if (allowed) load(); }, [allowed, load]);

  const when = (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleString(locale, { dateStyle: "short", timeStyle: "short" }) : "—");
  const areas = (row: BaselineHostRow) => deviatingSections(row.sections).filter((s) => !s.via_sync).map((s) => `${t(`baselines.area.${s.area}`)} (${t(`baselines.level.${s.severity}`)})`);
  const header = [t("baselines.table.firewall"), t("baselines.table.state"), t("baselines.table.areas"), t("baselines.table.compared"), t("reports.baselines.approvedBy"), t("reports.baselines.approvedAt")];
  const lines = (data?.hosts ?? []).map((row) => [row.name, t(`baselines.state.${shownState(row)}`), areas(row).join("; "), when(row.compared_at), row.baseline?.approved_by ?? "", when(row.baseline?.approved_at)]);

  if (!allowed) return null;
  const counts = data?.counts;
  return (
    <div className="print-sheet">
      <PrintHeader title={t("reports.baselines.title")} scope={data ? t("reports.baselines.alarmFrom", { level: t(`baselines.level.${data.alarm_level}`) }) : undefined} asked={asked} />
      <div className="mb-4 flex flex-wrap items-center justify-end gap-2 print:hidden">
        <Button disabled={!data} onClick={() => window.print()}><Printer size={14} />{t("reports.print.button")}</Button>
      </div>
      {error && <p role="alert" className="mb-3 text-sm text-[rgb(var(--tone-danger-text))]">{error}</p>}
      {!data && !error && <p className="text-slate-500">{t("common.loading")}</p>}
      {data && counts && (
        <>
          <p className="mb-2 text-sm text-slate-900">
            {t("reports.baselines.summary", { high: counts.high, medium: counts.medium, low: counts.low, clean: counts.clean, noBaseline: counts.no_baseline, other: counts.error + counts.other })}
          </p>
          {data.hosts.length === 0 ? <p className="text-sm text-slate-600">{t("baselines.empty")}</p> : (
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-300 text-xs uppercase tracking-wide text-slate-500">
                <tr>{header.map((h) => <th key={h} className="py-2 pr-2 font-medium">{h}</th>)}</tr>
              </thead>
              <tbody>
                {lines.map((cells, n) => (
                  <tr key={data.hosts[n].host_id} className="border-b border-slate-100 align-top">
                    <td className="py-1.5 pr-2 font-medium text-slate-900">{cells[0]}{data.hosts[n].cluster_name ? <span className="block text-xs font-normal text-slate-500">{data.hosts[n].cluster_name}</span> : null}</td>
                    {cells.slice(1).map((c, k) => <td key={k} className="py-1.5 pr-2">{c || "—"}</td>)}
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
