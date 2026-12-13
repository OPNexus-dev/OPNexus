"use client";

// P2-08 (1.44 Phase 2): the card "Pool usage" on Netzwerk › DHCP. How full each address pool is (Kea subnet, dnsmasq range, ISC range) from the numbers the
// sampler takes every five minutes, with the last 24 hours. Numbers only: the server counts the leases and drops them, the page shows no device. The server
// reads the stored numbers; no firewall is asked. The alarm "DHCP pool almost full" and the setting are explained in the hint.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Sparkline } from "@/components/ui/Sparkline";
import { InfoTip } from "@/components/ui/Tooltip";
import { api } from "@/lib/api";
import { DhcpServices } from "@/lib/dhcp";
import { DhcpUsage, PoolUsage, barPercent, poolLabel, poolSeries } from "@/lib/naming";
import { useEffect, useState } from "react";
import { Empty, TableProps, dash } from "./shared";

export type DhcpPoolUsageProps = TableProps & { /** What the page knows about the DHCP services of this firewall (null while it loads). */ services: DhcpServices | null };

function PoolRow({ pool, threshold }: { pool: PoolUsage; threshold: number }) {
  const { t, locale } = useLanguage();
  const percent = barPercent(pool);
  const name = poolLabel(pool.key);
  const series = poolSeries(pool);
  return (
    <li className="border-b border-slate-100 px-5 py-3 last:border-0" data-testid={`dhcp-pool-${pool.key}`}>
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone="neutral">{t(`network.dhcp.service.${pool.service}Short`)}</Badge>
        <span className="font-mono text-sm text-slate-800">{name}</span>
        {pool.over_threshold && <Badge tone="danger">{t("network.dhcp.usage.full", { percent: threshold })}</Badge>}
      </div>
      {percent === null ? (
        <p className="pt-1 text-sm text-slate-600" data-testid="dhcp-pool-unknown">
          {t(pool.size === null ? "network.dhcp.usage.notMeasurable" : "network.dhcp.usage.notCounted")}
        </p>
      ) : (
        <div className="pt-2">
          <div
            role="progressbar"
            aria-label={name}
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={Math.round(percent)}
            className="h-2 w-full overflow-hidden rounded-full bg-slate-100"
          >
            <div
              className="h-full rounded-full"
              style={{ width: `${percent}%`, background: `rgb(var(${pool.over_threshold ? "--tone-danger-text" : "--tone-info-text"}))` }}
            />
          </div>
          <p className="pt-1 text-sm tabular-nums text-slate-700" data-testid="dhcp-pool-numbers">
            {t("network.dhcp.usage.numbers", { used: (pool.used ?? 0).toLocaleString(locale), size: (pool.size ?? 0).toLocaleString(locale), percent: (pool.percent ?? 0).toLocaleString(locale) })}
          </p>
        </div>
      )}
      {series.length > 1 && (
        <div className="pt-2">
          <Sparkline label={t("network.dhcp.usage.history")} points={series} format={(v) => `${v.toLocaleString(locale)} %`} height={40} />
        </div>
      )}
    </li>
  );
}

/** The card. Nothing while the DHCP services are not known or none is installed; `network` changes after a change on the page, then it reads again. */
export function DhcpPoolUsage({ network, services }: DhcpPoolUsageProps) {
  const { t, errorMessage } = useLanguage();
  const [data, setData] = useState<DhcpUsage | null>(null);
  const [error, setError] = useState<string | null>(null);
  const there = services !== null && (services.dnsmasq.installed === true || services.kea.installed === true || services.isc.installed === true);
  useEffect(() => {
    if (!there) return;
    let cancelled = false;
    setError(null);
    // started in a promise chain: a failure of any kind ends up in the error line and not in the render
    Promise.resolve()
      .then(() => api.getDhcpUsage(network.host_id))
      .then((d) => !cancelled && setData(d))
      .catch((e) => !cancelled && setError(errorMessage(e, "network.dhcp.usage.loadFailed")));
    return () => {
      cancelled = true;
    };
    // errorMessage changes with the language only; a language switch must not read again
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [network, there]);
  if (!there) return null;
  const lease = (data && Object.entries(data.leases_active)) ?? [];
  return (
    <section data-testid="dhcp-pool-usage">
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 px-5 py-3">
        <h2 className="text-sm font-semibold text-slate-700">{t("network.dhcp.usage.title")}</h2>
        <InfoTip text={t("network.dhcp.usage.info", { percent: data?.threshold_percent ?? 90 })} label={t("network.dhcp.usage.title")} />
        {data && data.pools.length > 0 && !data.fresh && <Badge tone="warning">{t("network.dhcp.usage.stale")}</Badge>}
      </div>
      {error && (
        <p role="alert" className="px-5 py-2 text-sm text-slate-700" data-testid="dhcp-pool-usage-error">
          {error}
        </p>
      )}
      {!data && !error && <Empty text={t("common.loading")} />}
      {data && !data.sampler_enabled && <p className="px-5 py-2 text-sm text-slate-600" data-testid="dhcp-pool-usage-off">{t("network.dhcp.usage.off")}</p>}
      {data && data.sampler_enabled && data.pools.length === 0 && <p className="px-5 py-2 text-sm text-slate-600" data-testid="dhcp-pool-usage-none">{t("network.dhcp.usage.none")}</p>}
      {data && data.pools.length > 0 && (
        <ul>
          {data.pools.map((pool) => (
            <PoolRow key={pool.key} pool={pool} threshold={data.threshold_percent} />
          ))}
        </ul>
      )}
      {lease.length > 0 && (
        <p className="px-5 py-2 text-xs text-slate-500" data-testid="dhcp-pool-leases">
          {lease.map(([service, count]) => `${t(`network.dhcp.service.${service}Short`)}: ${t("network.dhcp.usage.leases", { count })}`).join(" · ") || dash}
        </p>
      )}
    </section>
  );
}
