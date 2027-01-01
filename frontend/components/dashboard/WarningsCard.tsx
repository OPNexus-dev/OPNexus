"use client";

import { RefreshCw, ShieldAlert } from "lucide-react";
import Link from "next/link";
import { AlarmActions } from "@/components/AlarmActions";
import { Badge } from "@/components/ui/Badge";
import { Skeleton } from "@/components/ui/Skeleton";
import { useLanguage } from "@/components/LanguageProvider";
import { baselineDriftLink, HEALTH_PROBLEM_TYPES, keaHaPartnerLink } from "@/lib/dashboardProblems";
import { QuietLine, SectionCard, certProblemLabel } from "./parts";
import { WarningsData } from "./useWarnings";

/** The number the tile and the card show: health alarms plus firmware hints; `loading` while one of the two lists is not there yet, `unknown` when the alarms could not be read (never a 0). */
export function warningCount(data: WarningsData): { loading: boolean; unknown: boolean; count: number } {
  const health = (data.problems ?? []).filter((p) => HEALTH_PROBLEM_TYPES.includes(p.problem_type));
  const unknown = data.problemsFailed;
  return { loading: !unknown && (data.problems === null || data.firmware === null), unknown, count: health.length + (data.firmware?.length ?? 0) };
}

/** Security and expiry warnings. The data is shared with the tile of the same name (`useWarnings`, asked only while one of them is shown). */
export function WarningsCard({ warnings }: { warnings: WarningsData }) {
  const { t, ts } = useLanguage();
  const healthProblems = (warnings.problems ?? []).filter((p) => HEALTH_PROBLEM_TYPES.includes(p.problem_type));
  const { loading: securityWarningsLoading, unknown: warningsUnknown, count: securityWarningCount } = warningCount(warnings);

  // Rule drift fires once per drifted rule, which can mean dozens of near-identical
  // rows for the same cluster (seen with real fleet data: 28 rows for one HA pair) —
  // collapse those into one summary row per cluster instead of flooding the panel.
  const nonDriftProblems = healthProblems.filter((p) => p.problem_type !== "rule_drift");
  const driftCountByCluster = new Map<string, number>();
  for (const p of healthProblems) {
    if (p.problem_type !== "rule_drift") continue;
    const cluster = String(p.context.cluster_name);
    driftCountByCluster.set(cluster, (driftCountByCluster.get(cluster) ?? 0) + 1);
  }

  return (
    <SectionCard id="security-warnings" title={t("dashboard.securityAndExpiryWarnings")} icon={ShieldAlert}>
      {warningsUnknown ? (
        <p role="alert" className="text-sm text-slate-700" data-testid="warnings-unknown">{t("dashboard.warningsUnknown")}</p>
      ) : securityWarningsLoading ? (
            <div className="space-y-2">{[0, 1].map((i) => <Skeleton key={i} className="h-10" />)}</div>
          ) : securityWarningCount === 0 ? (
            <QuietLine text={t("dashboard.noWarnings")} info={t("dashboard.noWarningsDescription")} />
          ) : (
            <ul className="divide-y divide-slate-100">
              {nonDriftProblems.map((problem) => (
                <li key={problem.id} className="py-2 text-sm">
                  {problem.problem_type === "host_offline" && (
                    <Link href="/hosts" className="touch-pad flex items-center justify-between gap-3 hover:underline">
                      <span className="min-w-0 truncate font-medium text-slate-900">{t("dashboard.hostIsOffline", { name: String(problem.context.host_name) })}</span>
                      <Badge tone="danger" className="shrink-0">{t("dashboard.hostOffline")}</Badge>
                    </Link>
                  )}
                  {(problem.problem_type === "gateway_down" || problem.problem_type === "resource_threshold" || problem.problem_type === "service_down") && (
                    <Link href={`/hosts/${String(problem.context.host_id)}`} className="touch-pad flex items-center justify-between gap-3 hover:underline">
                      <span className="min-w-0 truncate font-medium text-slate-900">
                        {String(problem.context.host_name)}: {ts(String(problem.context.gateway ?? problem.context.ressource ?? problem.context.dienst))}
                      </span>
                      <Badge tone="danger" className="shrink-0">{t(`dashboard.alert.${problem.problem_type}`)}</Badge>
                    </Link>
                  )}
                  {problem.problem_type === "api_rights_missing" && (
                    <Link href={`/hosts/${String(problem.context.host_id)}`} className="touch-pad flex items-center justify-between gap-3 hover:underline">
                      <span className="min-w-0 truncate font-medium text-slate-900">
                        {t("dashboard.apiRightsLine", { name: String(problem.context.host_name), read: t(`gateway.rights.read.${String(problem.context.lesezugriff)}`) })}
                      </span>
                      <Badge tone="warning" className="shrink-0">{t("dashboard.alert.api_rights_missing")}</Badge>
                    </Link>
                  )}
                  {problem.problem_type.startsWith("ha_") && (
                    <Link href="/settings/ha" className="touch-pad flex items-center justify-between gap-3 hover:underline">
                      <span className="min-w-0 truncate font-medium text-slate-900">{t(`dashboard.haLine.${problem.problem_type}`)}</span>
                      <Badge tone="danger" className="shrink-0">{t("dashboard.alert.ha")}</Badge>
                    </Link>
                  )}
                  {problem.problem_type === "kea_ha_partner" && (
                    <Link href={keaHaPartnerLink(problem.context.host_id)} className="touch-pad flex items-center justify-between gap-3 hover:underline" data-testid="dashboard-kea-ha-partner">
                      <span className="min-w-0 truncate font-medium text-slate-900">
                        {t("dashboard.keaHaLine", { name: String(problem.context.host_name), minutes: String(problem.context.dauer_min ?? "?") })}
                      </span>
                      <Badge tone="danger" className="shrink-0">{t("dashboard.alert.kea_ha")}</Badge>
                    </Link>
                  )}
                  {problem.problem_type === "baseline_drift" && (
                    <Link href={baselineDriftLink(problem.context.host_id)} className="touch-pad flex items-center justify-between gap-3 hover:underline" data-testid="dashboard-baseline-drift">
                      <span className="min-w-0 truncate font-medium text-slate-900">
                        {t("dashboard.baselineLine", { name: String(problem.context.host_name), count: Array.isArray(problem.context.sections) ? problem.context.sections.length : 1 })}
                      </span>
                      <Badge tone={problem.context.severity === "high" ? "danger" : "warning"} className="shrink-0">{t("dashboard.alert.baseline_drift")}</Badge>
                    </Link>
                  )}
                  {problem.problem_type === "server_disk" && (
                    <Link href="/settings/logs" className="touch-pad flex items-center justify-between gap-3 hover:underline">
                      <span className="min-w-0 truncate font-medium text-slate-900">
                        {t("dashboard.serverDiskLine", { pct: String(problem.context.belegt_prozent), free: String(problem.context.frei_gb) })}
                      </span>
                      <Badge tone="danger" className="shrink-0">{t("dashboard.alert.server_disk")}</Badge>
                    </Link>
                  )}
                  {problem.problem_type === "cert_expiry" && (
                    <Link href="/certificates" className="touch-pad flex items-center justify-between gap-3 hover:underline">
                      <span className="min-w-0 truncate font-medium text-slate-900">
                        {String(problem.context.host_name)}: {certProblemLabel(problem.context, t)}
                      </span>
                      <Badge tone={problem.context.status === "expired" ? "danger" : "warning"} className="shrink-0">
                        {problem.context.status === "expired" ? t("dashboard.expired") : t("dashboard.expires")}
                      </Badge>
                    </Link>
                  )}
                  <AlarmActions problem={problem} onChanged={() => warnings.refresh()} />
                </li>
              ))}
              {[...driftCountByCluster.entries()].map(([cluster, count]) => (
                <li key={`drift-${cluster}`} className="py-2 text-sm">
                  <Link href="/cluster" className="touch-pad flex items-center justify-between gap-3 hover:underline">
                    <span className="min-w-0 truncate font-medium text-slate-900">
                      {t("dashboard.driftLine", { cluster, count })}
                    </span>
                    <Badge tone="warning" className="shrink-0">{t("dashboard.driftBadge")}</Badge>
                  </Link>
                </li>
              ))}
              {warnings.firmware?.map((warning) => (
                <li key={`${warning.hostId}-${warning.kind}`} className="py-2 text-sm">
                  <Link href="/updates" className="touch-pad flex items-center justify-between gap-3 hover:underline">
                    <span className="min-w-0 truncate font-medium text-slate-900">
                      {warning.hostName}: {warning.kind === "major_update" ? t("dashboard.majorAvailable") : t("dashboard.stableAvailable")}
                    </span>
                    <Badge tone="info" className="shrink-0">
                      <RefreshCw size={12} /> {t("dashboard.updateBadge")}
                    </Badge>
                  </Link>
                </li>
              ))}
            </ul>
          )}
    </SectionCard>
  );
}
