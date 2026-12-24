"use client";

import { Layers } from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/Badge";
import { Skeleton } from "@/components/ui/Skeleton";
import { useLanguage } from "@/components/LanguageProvider";
import { api } from "@/lib/api";
import { BaselineHostRow, BaselineOverview, Level } from "@/lib/baselines";
import { QuietLine, SectionCard } from "./parts";

const SHOWN = 5;
const RANK: Record<string, number> = { high: 0, medium: 1, low: 2 };
const TONE: Record<Level, "danger" | "warning" | "neutral"> = { high: "danger", medium: "warning", low: "neutral" };

/** The level a firewall is shown with: the one of its comparison; a baseline file that no longer matches its hash counts as high (as the overview counts it). */
function levelOf(row: BaselineHostRow): Level {
  return row.state === "baseline_integrity" ? "high" : row.severity ?? "low";
}

/**
 * Baseline deviations (1.47, A-15, off ab Werk): how many firewalls deviate from their approved baseline, by level, and the five that deviate most, with a link
 * to their baseline page. Its own data (`GET /api/baselines`, right backups.read; database only, no firewall is asked); mounted only while the card is shown
 * and the right is held, so a hidden or locked card asks nothing.
 */
export function BaselineDriftCard() {
  const { t } = useLanguage();
  const [data, setData] = useState<BaselineOverview | null>(null);

  useEffect(() => {
    let active = true;
    api.getBaselines().then((d) => { if (active) setData(d); }).catch(() => { if (active) setData({ alarm_level: "high", counts: { high: 0, medium: 0, low: 0, clean: 0, no_baseline: 0, error: 0, other: 0 }, hosts: [] }); });
    return () => { active = false; };
  }, []);

  const deviating = (data?.hosts ?? []).filter((h) => h.enabled && (h.state === "drift" || h.state === "baseline_integrity"))
    .sort((a, b) => RANK[levelOf(a)] - RANK[levelOf(b)] || a.name.localeCompare(b.name));
  const withBaseline = data ? data.counts.high + data.counts.medium + data.counts.low + data.counts.clean + data.counts.error + data.counts.other : 0;
  return (
    <SectionCard id="baseline-drift-card" title={t("dashboard.cards.baseline_drift")} icon={Layers}>
      {data === null ? (
        <Skeleton className="h-10" />
      ) : withBaseline === 0 ? (
        <QuietLine text={t("dashboard.baseline.none")} />
      ) : deviating.length === 0 ? (
        <QuietLine text={t("dashboard.baseline.clean", { count: withBaseline })} />
      ) : (
        <>
          <p className="mb-2 flex flex-wrap items-center gap-2 text-sm text-slate-600">
            <span>{t("dashboard.baseline.deviating", { count: deviating.length })}</span>
            {(["high", "medium", "low"] as Level[]).filter((l) => data.counts[l] > 0).map((l) => <Badge key={l} tone={TONE[l]}>{t(`dashboard.baseline.level.${l}`, { count: data.counts[l] })}</Badge>)}
          </p>
          <ul className="divide-y divide-slate-100">
            {deviating.slice(0, SHOWN).map((host) => (
              <li key={host.host_id} className="py-2 text-sm">
                <Link href={`/baselines/${host.host_id}`} className="touch-pad flex items-center justify-between gap-3 hover:underline">
                  <span className="min-w-0 truncate font-medium text-slate-900">{host.name}</span>
                  <Badge tone={TONE[levelOf(host)]} className="shrink-0">{t(`dashboard.baseline.levelShort.${levelOf(host)}`)}</Badge>
                </Link>
              </li>
            ))}
          </ul>
          <Link href="/baselines" className="touch-link mt-3 inline-block text-sm text-sky-700 hover:underline">{t("dashboard.baseline.viewAll")}</Link>
        </>
      )}
    </SectionCard>
  );
}
