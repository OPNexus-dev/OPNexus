"use client";

// P2-12 (1.44 Phase 2): the card "Upstreams and effective names" on Netzwerk › DNS. The upstream state comes from the infra cache of Unbound (RTT, lame,
// TTL) for the servers this firewall forwards to, DoT included; it is read when the page loads and when `reloadKey` changes. The effective names
// (`listlocaldata`) can contain the names of DHCP clients, so that part is neither shown nor requested without `hosts.leases`, is only read on a click and is
// held in this component only. Nothing here changes a firewall.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge, BadgeTone } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { ScrollRow } from "@/components/ui/ScrollRow";
import { InfoTip } from "@/components/ui/Tooltip";
import { api } from "@/lib/api";
import { DnsLocalData, DnsUpstream, DnsUpstreams } from "@/lib/dnsDiag";
import { HostDns } from "@/lib/dns";
import { useHolds } from "@/lib/usePermissions";
import { useEffect, useState } from "react";
import { Empty, TableProps, dash } from "./shared";

export type DnsLiveDiagProps = TableProps & { /** The cached inventory of the firewall (null while it loads or when it could not be read). */ dns: HostDns | null; reloadKey: number };

const TONE: Record<DnsUpstream["state"], BadgeTone> = { ok: "success", lame: "danger", timeout: "danger", unknown: "neutral" };

function Upstreams({ hostId, active, failed, reloadKey }: { hostId: string; active: boolean; failed: boolean; reloadKey: number }) {
  const { t, errorMessage } = useLanguage();
  const [data, setData] = useState<DnsUpstreams | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    if (!active) return;
    let cancelled = false;
    setError(null);
    // started in a promise chain: a failure of any kind ends up in the error line and not in the render
    Promise.resolve()
      .then(() => api.getDnsUpstreams(hostId))
      .then((d) => !cancelled && setData(d))
      .catch((e) => !cancelled && setError(errorMessage(e, "network.dns.live.upstreams.loadFailed")));
    return () => {
      cancelled = true;
    };
    // errorMessage changes with the language only; a language switch must not read the firewall again
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hostId, active, reloadKey]);
  return (
    <div data-testid="dns-upstreams">
      <h3 className="px-5 pt-3 text-sm font-medium text-slate-700">
        {t("network.dns.live.upstreams.title")}
        <InfoTip text={t("network.dns.live.upstreams.hint")} size={13} className="ml-1 align-middle" />
      </h3>
      {error && (
        <p role="alert" className="px-5 py-2 text-sm text-slate-700" data-testid="dns-upstreams-error">
          {error}
        </p>
      )}
      {failed && <p className="px-5 py-2 text-sm text-slate-700" data-testid="dns-upstreams-inventory-failed">{t("network.dns.live.upstreams.inventoryFailed")}</p>}
      {!failed && !data && !error && <Empty text={t("common.loading")} />}
      {data?.status === "none" && <p className="px-5 py-2 text-sm text-slate-600">{t("network.dns.live.upstreams.none")}</p>}
      {data?.status === "unavailable" && <p className="px-5 py-2 text-sm text-slate-700">{t("network.dns.live.upstreams.unavailable")}</p>}
      {data?.status === "ok" && (
        <div data-testid="dns-upstreams-scroll">
        <ScrollRow layout="block" label={t("network.dns.live.upstreams.title")} fadeFrom="from-[rgb(var(--surface))]">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-xs text-slate-500">
              <th className="px-5 py-1 font-medium">{t("network.dns.live.upstreams.address")}</th>
              <th className="px-2 py-1 font-medium">{t("network.dns.live.upstreams.kind")}</th>
              <th className="px-2 py-1 font-medium">{t("network.dns.live.upstreams.state")}</th>
              <th className="px-2 py-1 font-medium">{t("network.dns.live.upstreams.rtt")}</th>
              <th className="px-2 py-1 font-medium">{t("network.dns.live.upstreams.ttl")}</th>
            </tr>
          </thead>
          <tbody>
            {data.rows.map((r, i) => (
              <tr key={i} className="border-t border-slate-100" data-testid="dns-upstream">
                <td className="px-5 py-1 font-mono text-slate-800">{r.address}</td>
                <td className="px-2 py-1 text-slate-600">{t(`network.dns.live.upstreams.kinds.${r.kind}`)}</td>
                <td className="px-2 py-1">
                  <Badge tone={TONE[r.state]}>{t(`network.dns.live.upstreams.states.${r.state}`)}</Badge>
                  {r.state === "timeout" && !!r.timeouts && <span className="ml-2 text-xs text-slate-500">{t("network.dns.live.upstreams.timeouts", { n: r.timeouts })}</span>}
                  {r.state === "unknown" && r.kind === "dot" && <span className="ml-2 text-xs text-slate-500">{t("network.dns.live.upstreams.dotNotSeen")}</span>}
                </td>
                <td className="px-2 py-1 text-slate-700">{r.rtt_ms === null ? dash : t("network.dns.live.upstreams.ms", { n: r.rtt_ms })}</td>
                <td className="px-2 py-1 text-slate-700">{r.ttl_s === null ? dash : t("network.dns.live.upstreams.seconds", { n: r.ttl_s })}</td>
              </tr>
            ))}
          </tbody>
        </table>
        </ScrollRow>
        </div>
      )}
    </div>
  );
}

function LocalData({ hostId }: { hostId: string }) {
  const { t, errorMessage } = useLanguage();
  const [q, setQ] = useState("");
  const [data, setData] = useState<DnsLocalData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const search = () => {
    setLoading(true);
    setError(null);
    Promise.resolve()
      .then(() => api.getDnsLocalData(hostId, q.trim()))
      .then((d) => setData(d))
      .catch((e) => {
        setData(null);
        setError(errorMessage(e, "network.dns.live.local.loadFailed"));
      })
      .finally(() => setLoading(false));
  };
  return (
    <div data-testid="dns-localdata">
      <h3 className="px-5 pt-3 text-sm font-medium text-slate-700">
        {t("network.dns.live.local.title")}
        <InfoTip text={t("network.dns.live.local.hint")} size={13} className="ml-1 align-middle" />
      </h3>
      <form
        className="flex flex-wrap items-center gap-2 px-5 py-2"
        onSubmit={(e) => {
          e.preventDefault();
          if (q.trim()) search();
        }}
      >
        <input
          className="w-64 rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
          value={q}
          maxLength={200}
          onChange={(e) => setQ(e.target.value)}
          placeholder={t("network.dns.live.local.placeholder")}
          aria-label={t("network.dns.live.local.placeholder")}
          data-testid="dns-localdata-q"
        />
        <Button type="submit" variant="outline" disabled={!q.trim()} loading={loading}>
          {t("network.dns.live.local.search")}
        </Button>
      </form>
      {error && (
        <p role="alert" className="px-5 py-2 text-sm text-slate-700" data-testid="dns-localdata-error">
          {error}
        </p>
      )}
      {data && data.rows.length === 0 && <p className="px-5 py-2 text-sm text-slate-600">{t("network.dns.live.local.none")}</p>}
      {data && data.rows.length > 0 && (
        <>
          <div className="overflow-x-auto" data-testid="dns-localdata-scroll">
          <table className="w-full text-sm">
            <tbody>
              {data.rows.map((r, i) => (
                <tr key={i} className="border-t border-slate-100" data-testid="dns-localdata-row">
                  <td className="px-5 py-1 font-mono text-slate-800">{r.name}</td>
                  <td className="px-2 py-1 text-slate-600">{r.rrtype}</td>
                  <td className="px-2 py-1 font-mono text-slate-700">{r.value}</td>
                </tr>
              ))}
            </tbody>
          </table>
          </div>
          {data.truncated && <p className="px-5 py-2 text-xs text-slate-500">{t("network.dns.live.local.truncated", { shown: data.rows.length, total: data.total })}</p>}
        </>
      )}
    </div>
  );
}

export function DnsLiveDiag({ network, dns, reloadKey }: DnsLiveDiagProps) {
  const { t } = useLanguage();
  const mayReadNames = useHolds("hosts.leases");
  const failed = dns !== null && dns.error != null;       // the inventory could not be read: say so, do not wait for it
  const ready = dns !== null && !failed;
  return (
    <Card id="dns-live-diag" data-testid="dns-live-diag" className="mb-4 scroll-mt-4 overflow-hidden">
      <div className="border-b border-slate-200 px-5 py-3">
        <h2 className="text-sm font-semibold text-slate-700">{t("network.dns.live.title")}</h2>
      </div>
      <Upstreams hostId={network.host_id} active={ready} failed={failed} reloadKey={reloadKey} />
      {mayReadNames && <LocalData key={network.host_id} hostId={network.host_id} />}
    </Card>
  );
}
