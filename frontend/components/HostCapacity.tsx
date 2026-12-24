"use client";

import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Skeleton } from "@/components/ui/Skeleton";
import { useLanguage } from "@/components/LanguageProvider";
import { InfoTip } from "@/components/ui/Tooltip";
import { api, Host, HostCapacity as Capacity } from "@/lib/api";
import { RefreshCw } from "lucide-react";
import { useCallback, useEffect, useState } from "react";

/** Share of a limit that is in use, shown as a bar; the colour follows the same thresholds as the alias hint (the default warning share is 80 %). */
export function usageTone(percent: number): string {
  return percent >= 95 ? "bg-red-500" : percent >= 80 ? "bg-flame-500" : "bg-emerald-500";
}

function Meter({ label, used, limit, percent }: { label: string; used: number; limit: number; percent: number }) {
  const { locale } = useLanguage();
  return (
    <div>
      <div className="flex flex-wrap items-baseline justify-between gap-2 text-sm">
        <span className="font-medium text-slate-700">{label}</span>
        <span className="text-slate-600">{used.toLocaleString(locale)} / {limit.toLocaleString(locale)} · {percent.toLocaleString(locale)} %</span>
      </div>
      <div className="mt-1 h-2 overflow-hidden rounded-full bg-slate-100" role="progressbar" aria-label={label} aria-valuenow={Math.min(percent, 100)} aria-valuemin={0} aria-valuemax={100}>
        <div className={`h-full ${usageTone(percent)}`} style={{ width: `${Math.max(Math.min(percent, 100), used > 0 ? 1 : 0)}%` }} />
      </div>
    </div>
  );
}

/** How full the pf tables and the state table of one firewall are (R19), read from the firewall when the page opens or on request. */
export function HostCapacity({ host }: { host: Host }) {
  const { t } = useLanguage();
  const [data, setData] = useState<Capacity | null>(null);
  const [failed, setFailed] = useState(false);

  const load = useCallback(() => {
    setFailed(false); setData(null);
    api.hostCapacity(host.id).then(setData).catch(() => setFailed(true));
  }, [host.id]);
  useEffect(() => { load(); }, [load]);

  return (
    <>
      <div className="mb-3 mt-8 flex items-center justify-between gap-3">
        <h2 className="text-lg font-semibold text-slate-900">
          {t("hostCapacity.title")}
          <InfoTip text={t("hostCapacity.note")} size={13} className="ml-1 align-middle" />
        </h2>
        <Button type="button" variant="ghost" onClick={load} aria-label={t("common.refresh")}><RefreshCw size={14} />{t("common.refresh")}</Button>
      </div>
      <Card className="mb-8 space-y-4 p-5">
        {!data && !failed && <Skeleton className="h-16 w-full" />}
        {failed && <p role="alert" className="text-sm text-red-600">{t("hostCapacity.loadFailed")}</p>}
        {data?.status === "unavailable" && <p className="text-sm text-slate-500">{t("hostCapacity.unavailable", { reason: t(`aliases.capacity.reason.${data.reason ?? "unreadable"}`) })}</p>}
        {data?.status === "ok" && data.tables && (
          <>
            <Meter label={t("hostCapacity.tables")} used={data.tables.used} limit={data.tables.limit} percent={data.tables.percent} />
            {data.states
              ? <Meter label={t("hostCapacity.states")} used={data.states.current} limit={data.states.limit} percent={Math.round((data.states.current * 1000) / (data.states.limit || 1)) / 10} />
              : <p className="text-sm text-slate-500">{t("hostCapacity.statesUnreadable")}</p>}
            {data.largest && data.largest.length > 0 && (
              <div>
                <p className="mb-1 text-sm font-medium text-slate-700">{t("hostCapacity.largest")}</p>
                <ul className="divide-y divide-slate-100 text-sm">
                  {data.largest.map((row) => (
                    <li key={row.name} className="flex justify-between gap-3 py-1"><span className="break-all text-slate-700">{row.name}</span><span className="shrink-0 text-slate-500">{row.count.toLocaleString("en-US")}</span></li>
                  ))}
                </ul>
              </div>
            )}
          </>
        )}
      </Card>
    </>
  );
}
