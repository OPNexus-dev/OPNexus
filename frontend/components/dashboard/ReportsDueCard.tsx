"use client";

import { CalendarClock } from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/Badge";
import { Skeleton } from "@/components/ui/Skeleton";
import { useLanguage } from "@/components/LanguageProvider";
import { api } from "@/lib/api";
import { reasonKey, ReportSummary } from "@/lib/reports";
import { QuietLine, SectionCard } from "./parts";

/**
 * Reports due (1.47, A-8, off ab Werk): the next scheduled report e-mails and the schedules whose last send did not happen (with the reason). Its own data
 * (`GET /api/report-schedules/summary`, right reports.read); mounted only while the card is shown and the right is held, so a hidden or locked card asks nothing.
 */
export function ReportsDueCard() {
  const { t, locale } = useLanguage();
  const [data, setData] = useState<ReportSummary | null>(null);

  useEffect(() => {
    let active = true;
    api.getReportSummary().then((d) => { if (active) setData(d); }).catch(() => { if (active) setData({ total: 0, enabled: 0, problems: 0, next: [], problem_items: [] }); });
    return () => { active = false; };
  }, []);

  const when = (iso: string) => new Date(iso).toLocaleString(locale, { dateStyle: "short", timeStyle: "short" });
  return (
    <SectionCard id="reports-due-card" title={t("dashboard.cards.reports_due")} icon={CalendarClock}>
      {data === null ? (
        <Skeleton className="h-10" />
      ) : data.total === 0 ? (
        <QuietLine text={t("dashboard.reports.none")} />
      ) : (
        <>
          {data.problem_items.length > 0 && (
            <ul className="mb-3 divide-y divide-slate-100">
              {data.problem_items.map((p) => (
                <li key={p.id} className="py-2 text-sm">
                  <Link href="/reports" className="touch-pad flex items-center justify-between gap-3 hover:underline">
                    <span className="min-w-0"><span className="block truncate font-medium text-slate-900">{p.name}</span><span className="block text-xs text-slate-600">{t(`reports.reason.${reasonKey(p.last_reason)}`)}</span></span>
                    <Badge tone={p.last_status === "failed" ? "danger" : "warning"} className="shrink-0">{t(`reports.status.${p.last_status ?? "failed"}`)}</Badge>
                  </Link>
                </li>
              ))}
            </ul>
          )}
          {data.next.length === 0 ? (
            <QuietLine text={t("dashboard.reports.allOff")} />
          ) : (
            <ul className="divide-y divide-slate-100">
              {data.next.map((n) => (
                <li key={n.id} className="py-2 text-sm">
                  <Link href="/reports" className="touch-pad flex items-center justify-between gap-3 hover:underline">
                    <span className="min-w-0 truncate font-medium text-slate-900">{n.name}</span>
                    <span className="shrink-0 text-xs text-slate-500">{when(n.next_run_at)}</span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
          <Link href="/reports" className="touch-link mt-3 inline-block text-sm text-sky-700 hover:underline">{t("dashboard.reports.viewAll")}</Link>
        </>
      )}
    </SectionCard>
  );
}
