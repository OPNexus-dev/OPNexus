"use client";

// P2-08 (1.44 Phase 2): the history under the Unbound statistics on Netzwerk › DNS. The sampler takes the sums of Unbound every five minutes; this shows
// the queries per 15 minutes of the last 24 hours and the share answered from the cache. Numbers only (never per client); read from the database, no firewall
// is asked. Nothing at all until there is a sample (the live tiles above it show the current sums).
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Card } from "@/components/ui/Card";
import { Sparkline } from "@/components/ui/Sparkline";
import { api } from "@/lib/api";
import { DnsUsage, querySeries } from "@/lib/naming";
import { useEffect, useState } from "react";

export function DnsUsageHistory({ hostId, reloadKey = 0 }: { hostId: string; reloadKey?: number }) {
  const { t, locale, errorMessage } = useLanguage();
  const [data, setData] = useState<DnsUsage | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let cancelled = false;
    setError(null);
    Promise.resolve()
      .then(() => api.getDnsUsage(hostId))
      .then((d) => !cancelled && setData(d))
      .catch((e) => !cancelled && setError(errorMessage(e, "network.dns.usage.loadFailed")));
    return () => {
      cancelled = true;
    };
    // errorMessage changes with the language only; a language switch must not read again
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hostId, reloadKey]);
  if (error) {
    return (
      <p role="alert" className="px-5 py-2 text-sm text-slate-700" data-testid="dns-usage-error">
        {error}
      </p>
    );
  }
  if (!data || data.sampled_at === null) return null;
  const series = querySeries(data.points);
  const ratio = data.hit_ratio === null ? null : (data.hit_ratio * 100).toLocaleString(locale, { minimumFractionDigits: 1, maximumFractionDigits: 1 });
  return (
    <Card id="dns-usage" data-testid="dns-usage" className="mb-4 scroll-mt-4 overflow-hidden px-5 py-4">
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500">{t("network.dns.usage.title")}</h3>
        {!data.fresh && <Badge tone="warning">{t("network.dns.usage.stale")}</Badge>}
      </div>
      {series.length > 1 ? (
        <Sparkline label={t("network.dns.usage.queries")} points={series} format={(v) => v.toLocaleString(locale)} height={48} />
      ) : (
        <p className="text-sm text-slate-500" data-testid="dns-usage-few">{t("network.dns.usage.few")}</p>
      )}
      {ratio !== null && <p className="pt-2 text-xs text-slate-500" data-testid="dns-usage-ratio">{t("network.dns.usage.ratio", { percent: ratio })}</p>}
    </Card>
  );
}
