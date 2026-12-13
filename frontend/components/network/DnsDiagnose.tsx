"use client";

// Netzwerk › DNS, card "Diagnostics" for ONE firewall (1.44, WP-17). Three tools and one tile row:
//   - Unbound statistics (queries, cache hits and misses, hit ratio): sums, read when the card opens and on "Read again". Reading resets nothing.
//   - Resolve a name on up to 20 firewalls, then the answers side by side (a split view or a sync that did not run shows as a difference).
//   - Test a forward: the same lookup, asked of the forward's server (port 53) from this firewall.
//   - Blocklist test, only when the inventory shows an active blocklist policy.
// Nothing is stored and nothing is changed on a firewall; the tests need `hosts.prepare` (the statistics only `hosts.read`) and are audited by the server.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Column, DataTable } from "@/components/ui/DataTable";
import { FieldGroup, Input } from "@/components/ui/Field";
import { InfoTip } from "@/components/ui/Tooltip";
import { api, ApiError, Host } from "@/lib/api";
import {
  DnsBlocklistTest, DnsForward, DnsResolveResponse, DnsResolveRow, DnsStats, HostDns, MAX_RESOLVE_HOSTS, answerData, answersDiffer, forwardTestBlock,
  hasActiveBlocklist, ratioPercent,
} from "@/lib/dns";
import { useReadOnlyFor } from "@/lib/useReadOnly";
import { Play, RefreshCw } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { SectionCard } from "./DnsBits";
import { dash } from "./shared";

type Loaded<T> = { state: "loading" } | { state: "error"; message: string } | { state: "done"; value: T };

export function DnsDiagnose({ hostId, dns }: { hostId: string; dns: HostDns | null }) {
  const { t } = useLanguage();
  const cannotProbe = useReadOnlyFor("hosts.prepare");
  const [name, setName] = useState("");
  const [result, setResult] = useState<Result | null>(null);

  return (
    <SectionCard id="dns-diagnose" title={t("network.dns.diag.title")} info={t("network.dns.diag.info")}>
      <StatsTiles hostId={hostId} />
      <ResolveTool hostId={hostId} name={name} onName={setName} cannotProbe={cannotProbe} result={result} onResult={setResult} />
      <ForwardTest hostId={hostId} forwards={dns?.forwards ?? []} name={name} cannotProbe={cannotProbe} onResult={setResult} />
      {hasActiveBlocklist(dns) && <BlocklistTool hostId={hostId} cannotProbe={cannotProbe} />}
    </SectionCard>
  );
}

function Tool({ title, info, children, testId }: { title: string; info: string; children: React.ReactNode; testId: string }) {
  return (
    <section className="border-t border-slate-200 px-5 py-4" data-testid={testId}>
      <h3 className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-slate-500">
        {title}
        <InfoTip text={info} label={title} />
      </h3>
      {children}
    </section>
  );
}

// ── Statistics ───────────────────────────────────────────────────────────────────────────────────────────────────

function StatsTiles({ hostId }: { hostId: string }) {
  const { t, locale } = useLanguage();
  const [stats, setStats] = useState<Loaded<DnsStats>>({ state: "loading" });
  const load = useCallback(() => {
    let cancelled = false;
    setStats({ state: "loading" });
    api
      .getDnsStats(hostId)
      .then((s) => !cancelled && setStats({ state: "done", value: s }))
      .catch((e) => !cancelled && setStats({ state: "error", message: e instanceof ApiError && e.status === 403 ? "forbidden" : "unreachable" }));
    return () => {
      cancelled = true;
    };
  }, [hostId]);
  useEffect(() => load(), [load]);

  const number = (n: number | null) => (n === null ? dash : n.toLocaleString(locale));
  const s = stats.state === "done" && stats.value.available ? stats.value : null;
  const percent = s ? ratioPercent(s.hit_ratio) : null;
  const reason = stats.state === "error" ? stats.message : stats.state === "done" && !stats.value.available ? stats.value.reason ?? "unreachable" : null;
  const tiles: [string, string][] = [
    ["queries", number(s?.queries ?? null)],
    ["cacheHits", number(s?.cache_hits ?? null)],
    ["cacheMisses", number(s?.cache_misses ?? null)],
    ["hitRatio", percent === null ? dash : `${percent.toLocaleString(locale, { minimumFractionDigits: 1, maximumFractionDigits: 1 })} %`],
  ];
  return (
    <section className="px-5 py-4" data-testid="dns-stats">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-slate-500">
          {t("network.dns.diag.stats.title")}
          <InfoTip text={t("network.dns.diag.stats.info")} label={t("network.dns.diag.stats.title")} />
        </h3>
        <Button variant="outline" onClick={load} loading={stats.state === "loading"} aria-label={t("network.dns.diag.stats.reload")}>
          {stats.state !== "loading" && <RefreshCw size={14} aria-hidden="true" />}
          {t("network.dns.diag.stats.reload")}
        </Button>
      </div>
      {reason ? (
        <p className="text-sm text-slate-500" data-testid="dns-stats-reason">{t(`network.dns.diag.stats.reason.${reason}`)}</p>
      ) : stats.state === "loading" ? (
        <p className="text-sm text-slate-500">{t("network.dns.diag.stats.loading")}</p>
      ) : (
        <dl className="grid grid-cols-2 gap-x-6 gap-y-3 lg:grid-cols-4">
          {tiles.map(([key, value]) => (
            <div key={key} className="min-w-0">
              <dt className="text-xs text-slate-500">{t(`network.dns.diag.stats.${key}`)}</dt>
              <dd className="mt-0.5 text-lg font-semibold tabular-nums text-slate-800" data-testid={`dns-stat-${key}`}>{value}</dd>
            </div>
          ))}
        </dl>
      )}
    </section>
  );
}

// ── Resolve a name ───────────────────────────────────────────────────────────────────────────────────────────────

type Result = { response: DnsResolveResponse };

function ResolveTool({ hostId, name, onName, cannotProbe, result, onResult }: {
  hostId: string; name: string; onName: (v: string) => void; cannotProbe: boolean; result: Result | null; onResult: (r: Result | null) => void;
}) {
  const { t, errorMessage } = useLanguage();
  const [hosts, setHosts] = useState<Host[] | null>(null);
  const [picked, setPicked] = useState<string[]>([hostId]);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    api.listHosts().then((list) => !cancelled && setHosts(list.filter((h) => h.enabled))).catch(() => !cancelled && setHosts([]));
    return () => {
      cancelled = true;
    };
  }, []);
  // Another firewall opened on the page: start again with that one.
  useEffect(() => {
    setPicked([hostId]);
    setError(null);
  }, [hostId]);

  const all = hosts ?? [];
  const current = all.find((h) => h.id === hostId);
  const cluster = current?.cluster_name ? all.filter((h) => h.cluster_name === current.cluster_name).map((h) => h.id) : [hostId];
  const ordered = [hostId, ...all.filter((h) => h.id !== hostId).map((h) => h.id)];
  const toggle = (id: string) => setPicked((p) => (p.includes(id) ? p.filter((x) => x !== id) : p.length >= MAX_RESOLVE_HOSTS ? p : [...p, id]));

  async function run(e: React.FormEvent) {
    e.preventDefault();
    setRunning(true);
    setError(null);
    onResult(null);
    try {
      onResult({ response: await api.resolveDns({ name: name.trim(), host_ids: picked }) });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setRunning(false);
    }
  }

  return (
    <Tool title={t("network.dns.diag.resolve.title")} info={t("network.dns.diag.resolve.info")} testId="dns-resolve">
      <form onSubmit={run} className="space-y-4">
        <fieldset disabled={cannotProbe} className="contents">
          <div className="max-w-md">
            <FieldGroup label={t("network.dns.diag.resolve.name")}>
              <Input required value={name} onChange={(e) => onName(e.target.value)} autoComplete="off" maxLength={253} placeholder={t("network.dns.diag.resolve.namePlaceholder")} />
            </FieldGroup>
          </div>
          <div>
            <div className="mb-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-slate-600">
              <span id="dns-resolve-hosts" className="font-medium">{t("network.dns.diag.resolve.hosts")}</span>
              <span className="text-xs text-slate-500">{t("network.dns.diag.resolve.hostsHint", { n: MAX_RESOLVE_HOSTS })}</span>
              <button type="button" className="inline-flex min-h-6 items-center px-1 text-xs text-brand-700 underline disabled:no-underline disabled:opacity-50 [@media(pointer:coarse)]:min-h-11" disabled={cluster.length < 2 || cannotProbe} onClick={() => setPicked(cluster.slice(0, MAX_RESOLVE_HOSTS))}>
                {t("network.dns.diag.resolve.selectCluster")}
              </button>
              <button type="button" className="inline-flex min-h-6 items-center px-1 text-xs text-brand-700 underline disabled:no-underline disabled:opacity-50 [@media(pointer:coarse)]:min-h-11" disabled={all.length < 2 || cannotProbe} onClick={() => setPicked(ordered.slice(0, MAX_RESOLVE_HOSTS))}>
                {t("network.dns.diag.resolve.selectAll", { n: MAX_RESOLVE_HOSTS })}
              </button>
              <button type="button" className="inline-flex min-h-6 items-center px-1 text-xs text-brand-700 underline disabled:no-underline disabled:opacity-50 [@media(pointer:coarse)]:min-h-11" disabled={picked.length === 0 || cannotProbe} onClick={() => setPicked([])}>
                {t("network.dns.diag.resolve.selectNone")}
              </button>
            </div>
            <div role="group" aria-labelledby="dns-resolve-hosts" data-testid="dns-resolve-picker" className="grid max-h-48 grid-cols-1 gap-x-6 gap-y-1 overflow-y-auto sm:grid-cols-2 lg:grid-cols-3">
              {ordered.map((id) => {
                const h = all.find((x) => x.id === id);
                if (!h) return null;
                return (
                  <div key={id}>
                    <label className="flex min-h-7 items-center gap-2 text-sm [@media(pointer:coarse)]:min-h-11">
                      <input type="checkbox" checked={picked.includes(id)} onChange={() => toggle(id)} disabled={!picked.includes(id) && picked.length >= MAX_RESOLVE_HOSTS} />
                      <span className="[overflow-wrap:anywhere]">{h.name}</span>
                    </label>
                  </div>
                );
              })}
            </div>
            {all.length > MAX_RESOLVE_HOSTS && <p className="mt-1 text-xs text-slate-500">{t("network.dns.diag.resolve.tooMany", { n: MAX_RESOLVE_HOSTS })}</p>}
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <Button type="submit" disabled={running || !name.trim() || picked.length === 0} loading={running}>
              {running ? t("network.dns.diag.resolve.running") : t("network.dns.diag.resolve.run")}
            </Button>
            {cannotProbe && <span className="text-xs text-slate-500" data-testid="dns-diag-noright">{t("network.dns.diag.resolve.noRight")}</span>}
          </div>
        </fieldset>
      </form>
      {error && <p role="alert" className="mt-3 text-sm text-red-600" data-testid="dns-resolve-error">{error}</p>}
      {result && <ResolveResult response={result.response} />}
    </Tool>
  );
}

function recordLines(row: DnsResolveRow): string[] {
  return Object.entries(row.records).flatMap(([type, rec]) => rec.answers.map((a) => `${type}  ${answerData(a)}`));
}

function ResolveResult({ response }: { response: DnsResolveResponse }) {
  const { t } = useLanguage();
  const answered = response.results.filter((r) => r.ok);
  const differs = answersDiffer(response.results);
  const columns: Column<DnsResolveRow>[] = [
    { key: "host", header: t("network.dns.diag.resolve.col.host"), priority: "primary", isTitle: true, cell: (r) => r.host_name },
    {
      key: "result", header: t("network.dns.diag.resolve.col.result"), priority: "primary",
      cell: (r) => r.ok
        ? <Badge tone={Object.keys(r.records).length ? "success" : "neutral"}>{Object.keys(r.records).length ? t("network.dns.diag.resolve.ok") : t("network.dns.diag.resolve.noRecords")}</Badge>
        : (
          <>
            <Badge tone={r.error === "disabled" || r.error === "server_not_forward" ? "neutral" : "danger"}>{t(`network.dns.diag.resolve.error.${r.error ?? "unreachable"}`)}</Badge>
            {r.message && <div className="mt-1 text-xs font-normal text-slate-500 [overflow-wrap:anywhere]" data-testid="dns-resolve-message">{r.message}</div>}
          </>
        ),
    },
    {
      key: "answers", header: t("network.dns.diag.resolve.col.answers"), priority: "high", mono: true,
      cell: (r) => (recordLines(r).length ? <span className="whitespace-pre-line [overflow-wrap:anywhere]">{recordLines(r).join("\n")}</span> : dash),
    },
    {
      key: "time", header: t("network.dns.diag.resolve.col.time"), priority: "medium", tabular: true,
      cell: (r) => Object.values(r.records).map((rec) => rec.query_time).find(Boolean) || dash,
    },
  ];
  return (
    <div className="mt-4" aria-live="polite" data-testid="dns-resolve-result">
      {response.server && <p className="mb-2 text-xs text-slate-500">{t("network.dns.diag.resolve.viaServer", { server: response.server })}</p>}
      {answered.length > 1 && (
        <p className="mb-2"><Badge tone={differs ? "warning" : "success"}>{differs ? t("network.dns.diag.resolve.differs") : t("network.dns.diag.resolve.same")}</Badge></p>
      )}
      <DataTable bare label={t("network.dns.diag.resolve.title")} rows={response.results} rowKey={(r) => r.host_id} columns={columns} mobile="cards" />
    </div>
  );
}

// ── Test a forward ───────────────────────────────────────────────────────────────────────────────────────────────

function ForwardTest({ hostId, forwards, name, cannotProbe, onResult }: {
  hostId: string; forwards: DnsForward[]; name: string; cannotProbe: boolean; onResult: (r: Result | null) => void;
}) {
  const { t, errorMessage } = useLanguage();
  const [running, setRunning] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function test(f: DnsForward) {
    setRunning(f.uuid);
    setError(null);
    onResult(null);
    try {
      onResult({ response: await api.resolveDns({ name: name.trim(), host_ids: [hostId], server: f.server }) });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setRunning(null);
    }
  }

  const columns: Column<DnsForward>[] = [
    { key: "server", header: t("network.field.server"), priority: "primary", isTitle: true, mono: true, cell: (f) => `${f.server}${f.port ? `:${f.port}` : ""}` },
    { key: "kind", header: t("network.dns.chips.forwards"), priority: "medium", cell: (f) => (f.kind === "dot" ? t("network.dns.chips.dot") : t("network.dns.chips.forwards")) },
    { key: "domain", header: t("network.field.domain"), priority: "high", cell: (f) => f.domain || dash },
  ];
  return (
    <Tool title={t("network.dns.diag.forward.title")} info={t("network.dns.diag.forward.info")} testId="dns-forward-test">
      {forwards.length === 0 ? (
        <p className="text-sm text-slate-500">{t("network.dns.diag.forward.none")}</p>
      ) : (
        <DataTable
          bare
          label={t("network.dns.diag.forward.title")}
          rows={forwards}
          rowKey={(f) => f.uuid}
          columns={columns}
          actions={(f) => {
            const block = forwardTestBlock(f);
            const reason = block ? t(`network.dns.diag.forward.blocked.${block}`) : !name.trim() ? t("network.dns.diag.forward.needName") : "";
            return [{ key: "test", icon: Play, label: reason ? `${t("network.dns.diag.forward.test")}: ${reason}` : t("network.dns.diag.forward.test"), onSelect: () => test(f), disabled: cannotProbe || !!reason || running !== null }];
          }}
        />
      )}
      {error && <p role="alert" className="mt-3 text-sm text-red-600" data-testid="dns-forward-error">{error}</p>}
    </Tool>
  );
}

// ── Blocklist test ───────────────────────────────────────────────────────────────────────────────────────────────

function BlocklistTool({ hostId, cannotProbe }: { hostId: string; cannotProbe: boolean }) {
  const { t, errorMessage } = useLanguage();
  const [domain, setDomain] = useState("");
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<DnsBlocklistTest | null>(null);

  async function run(e: React.FormEvent) {
    e.preventDefault();
    setRunning(true);
    setError(null);
    setResult(null);
    try {
      setResult(await api.testDnsBlocklist(hostId, domain.trim()));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setRunning(false);
    }
  }

  return (
    <Tool title={t("network.dns.diag.blocklist.title")} info={t("network.dns.diag.blocklist.info")} testId="dns-blocklist-test">
      <form onSubmit={run} className="flex flex-wrap items-end gap-3">
        <fieldset disabled={cannotProbe} className="contents">
          <div className="w-full max-w-md">
            <FieldGroup label={t("network.dns.diag.blocklist.domain")}>
              <Input required value={domain} onChange={(e) => setDomain(e.target.value)} autoComplete="off" maxLength={253} placeholder={t("network.dns.diag.resolve.namePlaceholder")} />
            </FieldGroup>
          </div>
          <Button type="submit" disabled={running || !domain.trim()} loading={running}>
            {running ? t("network.dns.diag.blocklist.running") : t("network.dns.diag.blocklist.run")}
          </Button>
        </fieldset>
      </form>
      {error && <p role="alert" className="mt-3 text-sm text-red-600" data-testid="dns-blocklist-error">{error}</p>}
      {result && (
        <p className="mt-3 flex flex-wrap items-center gap-2 text-sm" aria-live="polite" data-testid="dns-blocklist-result">
          <Badge tone={result.blocked ? "danger" : "success"}>{result.blocked ? t("network.dns.diag.blocklist.blocked") : t("network.dns.diag.blocklist.notBlocked")}</Badge>
          <span className="font-mono [overflow-wrap:anywhere]">{result.domain}</span>
        </p>
      )}
    </Tool>
  );
}
