"use client";

import { Globe } from "lucide-react";
import Link from "next/link";
import { Badge } from "@/components/ui/Badge";
import { EmptyState } from "@/components/ui/EmptyState";
import { Skeleton } from "@/components/ui/Skeleton";
import { GatewayStateBadge, gatewayNumbers, isUnmonitored } from "@/components/GatewayStatus";
import { useLanguage } from "@/components/LanguageProvider";
import { DashboardSummary } from "@/lib/api";
import { SectionCard } from "./parts";

const GATEWAY_ORDER: Record<string, number> = { offline: 0, degraded: 1, unknown: 2, forced_down: 3, online: 4 };

export function GatewaysCard({ summary }: { summary: DashboardSummary | null }) {
  const { t } = useLanguage();
  const gatewayRows = (summary?.hosts ?? [])
    .flatMap((host) => (host.gateways ?? []).map((gateway) => ({ host, gateway })))
    .sort((a, b) => GATEWAY_ORDER[a.gateway.state] - GATEWAY_ORDER[b.gateway.state]);
  const monitoredGateways = gatewayRows.filter(({ gateway }) => !isUnmonitored(gateway));
  const unmonitoredGateways = gatewayRows.length - monitoredGateways.length;
  return (
    <SectionCard title={t("dashboard.gateways")} icon={Globe}>
      {summary === null ? (
        <div className="space-y-2">{[0, 1].map((i) => <Skeleton key={i} className="h-10" />)}</div>
      ) : gatewayRows.length === 0 ? (
        <EmptyState icon={Globe} title={t("dashboard.noGateways")} description={t("dashboard.noGatewaysDescription")} />
      ) : (
        <ul className="divide-y divide-slate-100">
          {monitoredGateways.slice(0, 8).map(({ host, gateway }) => (
            <li key={`${host.id}-${gateway.name}`} className="flex flex-wrap items-center justify-between gap-2 py-2 text-sm">
              <Link href={`/hosts/${host.id}`} className="touch-pad min-w-0 truncate font-medium text-sky-700 hover:underline">
                {host.name} · {gateway.name}
              </Link>
              <span className="flex flex-wrap items-center gap-2">
                <span className="text-xs text-slate-500">{gatewayNumbers(gateway, t)}</span>
                {!gateway.alert_enabled && <Badge tone="neutral">{t("gateway.alert.off")}</Badge>}
                <GatewayStateBadge state={gateway.state} />
              </span>
            </li>
          ))}
          {monitoredGateways.length > 8 && (
            <li className="py-2 text-xs text-slate-500">{t("dashboard.moreGateways", { count: monitoredGateways.length - 8 })}</li>
          )}
          {unmonitoredGateways > 0 && (
            <li className="py-2 text-sm">
              <Link href="/network/gateways" className="touch-link text-slate-600 hover:underline">{t("dashboard.unmonitoredGateways", { count: unmonitoredGateways })}</Link>
            </li>
          )}
        </ul>
      )}
    </SectionCard>
  );
}
