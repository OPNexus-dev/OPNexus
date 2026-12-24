"use client";

import Link from "next/link";
import { ArrowRight, ShieldCheck } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { BaselinesFrame } from "@/components/baselines/BaselinesFrame";
import { LevelBadge, StateBadge, useWhen } from "@/components/baselines/BaselineBits";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { EmptyState } from "@/components/ui/EmptyState";
import { Loading } from "@/components/ui/Loading";
import { StatChip } from "@/components/ui/StatChip";
import { Column, DataTable } from "@/components/ui/DataTable";
import { Tooltip } from "@/components/ui/Tooltip";
import { api } from "@/lib/api";
import { BaselineHostRow, BaselineOverview, deviatingSections, shownState } from "@/lib/baselines";

const MAX_CHIPS = 4;

/**
 * Baselines, overview (1.47, A-5): one short summary and one table, a row per firewall. Everything comes from what the nightly comparison stored: no firewall is
 * asked, no value is shown (the values are on the page of one firewall).
 */
export default function BaselinesPage() {
  return <BaselinesFrame active="overview">{(allowed) => <Overview allowed={allowed} />}</BaselinesFrame>;
}

function Overview({ allowed }: { allowed: boolean }) {
  const { t, errorMessage } = useLanguage();
  const when = useWhen();
  const [data, setData] = useState<BaselineOverview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(() => {
    api.getBaselines().then((d) => { setData(d); setError(null); }).catch((e) => setError(errorMessage(e, "baselines.loadFailed")));
  }, [errorMessage]);
  useEffect(() => { if (allowed) load(); }, [allowed, load]);
  if (error) {
    return <div><p role="alert" className="text-sm text-[rgb(var(--tone-danger-text))]">{error}</p><Button variant="ghost" onClick={load}>{t("baselines.retry")}</Button></div>;
  }
  if (!data) return <Card className="p-6"><Loading>{t("baselines.loading")}</Loading></Card>;
  if (data.hosts.length === 0) return <EmptyState icon={ShieldCheck} title={t("baselines.empty")} />;
  const counts = data.counts;
  const columns: Column<BaselineHostRow>[] = [
    {
      key: "firewall", header: t("baselines.table.firewall"), priority: "primary", isTitle: true,
      cell: (row) => (
        <>
          <Link href={`/baselines/${row.host_id}`} className="font-medium text-slate-900 hover:underline">{row.name}</Link>
          {row.cluster_name && <div className="text-xs font-normal text-slate-500">{row.cluster_name}</div>}
        </>
      ),
    },
    {
      key: "state", header: t("baselines.table.state"), priority: "primary",
      cell: (row) => {
        const state = shownState(row);
        return (
          <Tooltip content={t(`baselines.stateHint.${state}`)} focusable disabled={state === "clean" || state === "drift"}>
            <span><StateBadge state={state} /></span>
          </Tooltip>
        );
      },
    },
    {
      key: "areas", header: t("baselines.table.areas"), priority: "high",
      cell: (row) => {
        const chips = deviatingSections(row.sections).filter((s) => !s.via_sync);
        return chips.length === 0 ? <span className="text-slate-500">{t("baselines.table.none")}</span> : (
          <ul className="flex flex-wrap gap-1">
            {chips.slice(0, MAX_CHIPS).map((s) => (
              <li key={s.area} className="inline-flex items-center gap-1 text-xs">
                <span className="text-slate-700">{t(`baselines.area.${s.area}`)}</span><LevelBadge level={s.severity} />
              </li>
            ))}
            {chips.length > MAX_CHIPS && <li className="text-xs text-slate-500">+{chips.length - MAX_CHIPS}</li>}
          </ul>
        );
      },
    },
    { key: "compared", header: t("baselines.table.compared"), priority: "high", className: "whitespace-nowrap text-slate-600", cell: (row) => (row.compared_at ? when(row.compared_at) : t("baselines.table.never")) },
    {
      key: "marks", header: t("baselines.table.marks"), priority: "medium",
      cell: (row) => (row.alarm || row.marks?.acknowledged_at || row.marks?.muted_until ? (
        <div className="flex flex-wrap gap-1">
          {row.alarm && <Badge tone="danger">{t("baselines.marks.open")}</Badge>}
          {row.marks?.acknowledged_at && <Badge tone="neutral">{t("baselines.marks.acknowledged")}</Badge>}
          {row.marks?.muted_until && <Badge tone="neutral">{t("baselines.marks.muted", { time: when(row.marks.muted_until) })}</Badge>}
        </div>
      ) : <span className="text-slate-300">–</span>),
    },
  ];
  return (
    <div className="space-y-4">
      <Card className="flex flex-wrap items-center gap-2 p-4" aria-label={t("baselines.summary.label")}>
        <StatChip count={counts.high} label={t("baselines.summary.high")} tone="danger" />
        <StatChip count={counts.medium} label={t("baselines.summary.medium")} tone="warning" />
        <StatChip count={counts.low} label={t("baselines.summary.low")} tone="info" />
        <StatChip count={counts.clean} label={t("baselines.summary.clean")} tone="success" />
        <StatChip count={counts.no_baseline} label={t("baselines.summary.noBaseline")} />
        <StatChip count={counts.error + counts.other} label={t("baselines.summary.cannotJudge")} tone="warning" />
        <span className="ml-auto text-xs text-slate-500">{t("baselines.summary.alarmFrom", { level: t(`baselines.level.${data.alarm_level}`) })}</span>
      </Card>
      <DataTable
        label={t("baselines.table.label")}
        rows={data.hosts}
        rowKey={(row) => row.host_id}
        columns={columns}
        actions={(row) => [{ key: "open", label: t("baselines.table.open"), icon: ArrowRight, href: `/baselines/${row.host_id}` }]}
        visibleActions={1}
      />
      {counts.no_baseline > 0 && <p className="text-sm text-slate-600">{t("baselines.noBaselineHint", { count: counts.no_baseline })}</p>}
    </div>
  );
}
