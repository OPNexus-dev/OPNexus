"use client";

import { Activity, ScrollText } from "lucide-react";
import Link from "next/link";
import { Badge } from "@/components/ui/Badge";
import { EmptyState } from "@/components/ui/EmptyState";
import { Skeleton } from "@/components/ui/Skeleton";
import { useLanguage } from "@/components/LanguageProvider";
import { DashboardSummary } from "@/lib/api";
import { activityStatusLabel, auditEntityLabel, auditLabel } from "@/lib/audit";
import { SectionCard, timeAgo } from "./parts";

/** Activity. The data is the summary the page loads once; the server sends it only to an account with audit.read. */
export function ActivityCard({ summary }: { summary: DashboardSummary | null }) {
  const { language, t } = useLanguage();
  return (
    <SectionCard title={t("dashboard.activity")} icon={Activity}>
          {summary === null ? (
            <div className="space-y-2">{[0, 1].map((i) => <Skeleton key={i} className="h-10" />)}</div>
          ) : summary.recent_activity.length === 0 ? (
            <EmptyState icon={ScrollText} title={t("dashboard.noActivity")} />
          ) : (
            <>
              <ul className="divide-y divide-slate-100">
                {summary.recent_activity.slice(0, 8).map((item) => (
                  <li key={item.id} className="py-2 text-sm">
                    <div className="flex items-center justify-between gap-3">
                      <span className="block min-w-0 line-clamp-2 [overflow-wrap:anywhere] sm:line-clamp-none sm:truncate" data-testid="activity-title">
                        <span className="font-medium text-slate-900">{auditEntityLabel(t, item.entity_name) ?? auditLabel(t, "kind", item.kind)}</span>
                        <span className="text-slate-500"> · {auditLabel(t, "action", item.action)}{item.host_name ? ` · ${item.host_name}` : ""}</span>
                      </span>
                      <Badge tone={item.status === "success" ? "success" : item.status === "error" ? "danger" : "neutral"} className="shrink-0">
                        {activityStatusLabel(t, item)}
                      </Badge>
                    </div>
                    <p className="mt-0.5 text-xs text-slate-400">{item.actor} · {timeAgo(item.created_at, language, t)}</p>
                  </li>
                ))}
              </ul>
              <Link href="/audit" className="touch-link mt-3 inline-block text-sm text-sky-700 hover:underline">
                {t("dashboard.viewAudit")}
              </Link>
            </>
          )}
    </SectionCard>
  );
}
