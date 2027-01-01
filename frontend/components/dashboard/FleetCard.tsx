"use client";

import { Layers, Network } from "lucide-react";
import Link from "next/link";
import { Badge } from "@/components/ui/Badge";
import { EmptyState } from "@/components/ui/EmptyState";
import { Skeleton } from "@/components/ui/Skeleton";
import { StatusDot } from "@/components/ui/StatusDot";
import { ApiRightsBadge } from "@/components/GatewayStatus";
import { useLanguage } from "@/components/LanguageProvider";
import { DashboardSummary } from "@/lib/api";
import { SectionCard } from "./parts";

export function FleetCard({ summary }: { summary: DashboardSummary | null }) {
  const { t } = useLanguage();
  return (
    <SectionCard title={t("dashboard.fleetHealth")} icon={Layers}>
      {summary === null ? (
        <div className="space-y-2">{[0, 1].map((i) => <Skeleton key={i} className="h-10" />)}</div>
      ) : summary.hosts.length === 0 ? (
        <EmptyState icon={Network} title={t("dashboard.noHosts")} action={<span className="flex flex-wrap justify-center gap-x-4 gap-y-1"><Link href="/setup" className="text-sm font-medium text-sky-700 hover:underline">{t("dashboard.startSetup")}</Link><Link href="/hosts" className="text-sm text-sky-700 hover:underline">{t("dashboard.toHosts")}</Link></span>} />
      ) : (
        <ul className="divide-y divide-slate-100">
          {summary.hosts.map((host) => (
            <li key={host.id} className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 py-2 text-sm">
              <Link href={`/hosts/${host.id}`} className="touch-pad max-w-full shrink-0 truncate font-medium text-sky-700 hover:underline">
                {host.name}
              </Link>
              <div className="ml-auto flex min-w-0 flex-wrap items-center justify-end gap-2">
                {host.api_rights_missing && host.api_rights_missing.length > 0 && <ApiRightsBadge reads={host.api_rights_missing} />}
                {host.cluster_name && <Badge tone="neutral">{host.cluster_name}</Badge>}
                {host.carp_status && <Badge tone={host.carp_status === "MASTER" ? "success" : "info"}>{host.carp_status}</Badge>}
                <StatusDot status={host.status} />
              </div>
            </li>
          ))}
        </ul>
      )}
    </SectionCard>
  );
}
