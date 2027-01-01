"use client";

import { ScrollCard } from "@/components/ui/ScrollCard";
import { Card } from "@/components/ui/Card";
import { EmptyState } from "@/components/ui/EmptyState";
import { Skeleton } from "@/components/ui/Skeleton";
import { Spinner } from "@/components/ui/Spinner";
import { api, AliasOption, Host } from "@/lib/api";
import { useLanguage } from "@/components/LanguageProvider";
import { groupHostsByCluster } from "@/lib/clusters";
import { aliasContentKey } from "@/lib/aliasContent";
import { Button } from "@/components/ui/Button";
import { Network, RefreshCw, X } from "lucide-react";
import { SoloHosts } from "@/components/SoloHosts";
import { useEffect, useState } from "react";

// Unlike rules, aliases have a natural cross-host identity: their name.
// So drift here means either "missing on some hosts" or "same name,
// different content" — both computed directly by name, no fingerprinting.
// The same entries in another order are the same content (aliasContent.ts).
interface AliasRow {
  name: string;
  type: string;
  byHost: Map<string, AliasOption>;
  drifted: boolean;
}

interface ClusterState {
  hosts: Host[];
  loading: boolean;
  rows: AliasRow[];
  driftedCount: number;
  /** Firewalls that did not answer: the comparison says nothing about them (never "no differences"). */
  unreachable: Host[];
}

async function computeClusterDrift(clusterHosts: Host[]): Promise<Omit<ClusterState, "hosts" | "loading">> {
  const perHostAliases = await Promise.all(
    clusterHosts.map(async (host) => {
      try {
        return { host, aliases: await api.getHostAliases(host.id) };
      } catch {
        return { host, aliases: null as AliasOption[] | null };
      }
    })
  );

  const reachable = perHostAliases.filter((r): r is { host: Host; aliases: AliasOption[] } => r.aliases !== null);
  const unreachable = perHostAliases.filter((r) => r.aliases === null).map((r) => r.host);
  const byName = new Map<string, Omit<AliasRow, "drifted">>();
  for (const { host, aliases } of reachable) {
    for (const alias of aliases) {
      const row = byName.get(alias.name) ?? { name: alias.name, type: alias.type, byHost: new Map<string, AliasOption>() };
      row.byHost.set(host.id, alias);
      byName.set(alias.name, row);
    }
  }

  const rows = Array.from(byName.values())
    .map((row) => {
      const contents = new Set(Array.from(row.byHost.values()).map((a) => aliasContentKey(a.content)));
      const drifted = row.byHost.size < reachable.length || contents.size > 1;
      return { ...row, drifted };
    })
    .sort((a, b) => a.name.localeCompare(b.name));

  return { rows, driftedCount: rows.filter((row) => row.drifted).length, unreachable };
}

export function LiveAliasesDrift() {
  const { t, errorMessage, locale } = useLanguage();
  const [clusterStates, setClusterStates] = useState<Record<string, ClusterState> | null>(null);
  const [reload, setReload] = useState(0);
  const [readAt, setReadAt] = useState<Date | null>(null);
  const [ungrouped, setUngrouped] = useState<Host[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setReadAt(null);
    api
      .listHosts()
      .then((hosts) => {
        if (!active) return;
        const { clusters, ungrouped: solo } = groupHostsByCluster(hosts);
        setUngrouped(solo);

        const initial: Record<string, ClusterState> = {};
        for (const [clusterName, clusterHosts] of Object.entries(clusters)) {
          initial[clusterName] = { hosts: clusterHosts, loading: true, rows: [], driftedCount: 0, unreachable: [] };
        }
        setClusterStates(initial);

        const all = Object.entries(clusters).map(([clusterName, clusterHosts]) =>
          computeClusterDrift(clusterHosts).then((result) => {
            if (!active) return;
            setClusterStates((prev) => ({
              ...prev,
              [clusterName]: { hosts: clusterHosts, loading: false, ...result },
            }));
          }),
        );
        void Promise.all(all).then(() => { if (active) setReadAt(new Date()); });
      })
      .catch((e) => { if (active) setError(errorMessage(e, "drift.loadAliasesFailed")); });
    return () => { active = false; };
  }, [errorMessage, reload]);

  if (error) return <p className="text-sm text-red-600">{error}</p>;
  if (!clusterStates) return <LiveAliasesSkeleton />;

  const clusterEntries = Object.entries(clusterStates);

  return (
    <div className="space-y-8">
      <div className="flex items-center justify-end gap-3 text-xs text-slate-500">
        {readAt && <span data-testid="drift-read-at">{t("drift.readAt", { time: readAt.toLocaleTimeString(locale) })}</span>}
        <Button variant="ghost" onClick={() => setReload((n) => n + 1)} disabled={!readAt}><RefreshCw size={14} />{t("rules.local.refresh")}</Button>
      </div>
      {clusterEntries.length === 0 && ungrouped.length === 0 && (
        <EmptyState icon={Network} title={t("drift.noHosts")} />
      )}

      {clusterEntries.map(([clusterName, cluster]) => (
        <div key={clusterName}>
          <div className="mb-1 flex items-baseline gap-2">
            <h3 className="text-lg font-semibold text-slate-900">{clusterName}</h3>
            {cluster.loading ? (
              <span className="flex items-center gap-1.5 text-sm text-slate-400">
                <Spinner size={13} />
                {t("drift.comparingAliases", { count: cluster.hosts.length })}
              </span>
            ) : (
              <span className="text-sm text-slate-500">
                {t(cluster.unreachable.length > 0 ? "drift.aliasesIdenticalPartial" : "drift.aliasesIdentical", { same: cluster.rows.length - cluster.driftedCount, total: cluster.rows.length })}
                {cluster.driftedCount > 0 && t("drift.someDiffer", { count: cluster.driftedCount })}
              </span>
            )}
          </div>
          {!cluster.loading && cluster.unreachable.length > 0 && (
            <p role="alert" className="mb-2 text-sm text-red-600" data-testid="drift-unreachable">{t("drift.unreachable", { hosts: cluster.unreachable.map((h) => h.name).join(", ") })}</p>
          )}

          {cluster.loading ? (
            <Card className="p-5">
              <Skeleton className="mb-2 h-3 w-full" />
              <Skeleton className="mb-2 h-3 w-5/6" />
              <Skeleton className="h-3 w-3/4" />
            </Card>
          ) : cluster.rows.length === 0 ? (
            cluster.unreachable.length === 0 && <p className="mb-4 text-sm text-slate-500">{t("drift.noAliases")}</p>
          ) : (
            <ScrollCard>
              {cluster.driftedCount === 0 && cluster.unreachable.length === 0 && (
                <p className="border-b border-slate-100 px-5 py-2 text-sm text-emerald-600">
                  {t("drift.noDiffs")}
                </p>
              )}
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
                  <tr>
                    <th className="px-5 py-3 font-medium">{t("drift.colName")}</th>
                    <th className="px-5 py-3 font-medium">{t("drift.colType")}</th>
                    {cluster.hosts.map((host) => (
                      <th key={host.id} className="px-5 py-3 font-medium">
                        {host.name}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {cluster.rows.map((row) => (
                    <tr
                      key={row.name}
                      className={`border-b border-slate-100 last:border-0 ${row.drifted ? "bg-flame-50" : ""}`}
                    >
                      <td className="px-5 py-3 font-mono text-slate-900">{row.name}</td>
                      <td className="px-5 py-3 text-slate-500">{row.type}</td>
                      {cluster.hosts.map((host) => {
                        const alias = row.byHost.get(host.id);
                        const unknown = cluster.unreachable.some((h) => h.id === host.id);
                        return (
                          <td key={host.id} className="px-5 py-3">
                            {unknown ? (
                              <span className="text-slate-400" title={t("drift.unknownCell")}>?</span>
                            ) : alias ? (
                              <span className="whitespace-pre-wrap font-mono text-xs text-slate-700">
                                {alias.content || t("drift.empty")}
                              </span>
                            ) : (
                              <X size={16} className="text-red-400" />
                            )}
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </ScrollCard>
          )}
        </div>
      ))}

      {ungrouped.length > 0 && (
        <div>
          <h3 className="mb-2 text-lg font-semibold text-slate-900">{t("drift.noCluster")}</h3>
          <p className="mb-3 text-sm text-slate-500">
            {t("drift.noClusterAliasesHint")}
          </p>
          <SoloHosts hosts={ungrouped} />
        </div>
      )}
    </div>
  );
}

function LiveAliasesSkeleton() {
  return (
    <div className="space-y-2">
      <Skeleton className="h-5 w-32" />
      <Card className="p-5">
        <Skeleton className="mb-2 h-3 w-full" />
        <Skeleton className="mb-2 h-3 w-5/6" />
        <Skeleton className="h-3 w-3/4" />
      </Card>
    </div>
  );
}
