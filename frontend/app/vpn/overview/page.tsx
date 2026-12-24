"use client";

import { Network } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { PageHeader } from "@/components/ui/PageHeader";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { EmptyState } from "@/components/ui/EmptyState";
import { Loading } from "@/components/ui/Loading";
import { SegmentedControl } from "@/components/ui/SegmentedControl";
import { useLanguage } from "@/components/LanguageProvider";
import { KindSample, VpnGraphView } from "@/components/vpn/VpnGraph";
import { VpnTable } from "@/components/vpn/VpnTable";
import { api } from "@/lib/api";
import { mayRead } from "@/lib/mayRead";
import { buildGraph, defaultCollapsed, layoutGraph, tableRows, VPN_KINDS, type VpnGraph, type VpnSources } from "@/lib/vpnOverview";

type View = "diagram" | "table";

/** What this account may not read is left out (no 403 in the console); the three tunnel lists are the point of the page and need vpn.read. */
async function optional<T>(permission: string, read: () => Promise<T>): Promise<T | null> {
  if (!(await mayRead(permission))) return null;
  try { return await read(); } catch { return null; }
}

export default function VpnOverviewPage() {
  const { t, errorMessage } = useLanguage();
  const [graph, setGraph] = useState<VpnGraph | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [view, setView] = useState<View>("diagram");
  const [collapsed, setCollapsed] = useState<ReadonlySet<string>>(new Set());

  async function load() {
    try {
      const [ipsec, openvpn, wireguard, hosts, groups, overlay] = await Promise.all([
        api.listIpsecTunnels(), api.listOpenVpnInstances(), api.listWireguardTunnels(),
        optional("hosts.read", () => api.listHosts()),
        optional("policy.read", () => api.listGroups()),
        optional("settings.read", () => api.getOverlay()),
      ]);
      const sources: VpnSources = { ipsec, openvpn, wireguard, hosts, groups, overlay };
      const built = buildGraph(sources);
      setGraph(built);
      setCollapsed(defaultCollapsed(built));
      setError(null);
    } catch (e) {
      setError(errorMessage(e, "vpnOverview.loadFailed"));
    }
  }

  useEffect(() => { load(); }, []);

  const layout = useMemo(() => (graph ? layoutGraph(graph, collapsed) : null), [graph, collapsed]);
  const rows = useMemo(() => (graph ? tableRows(graph) : []), [graph]);
  const toggle = useCallback((id: string) => setCollapsed((prev) => { const next = new Set(prev); if (next.has(id)) next.delete(id); else next.add(id); return next; }), []);
  const unassigned = rows.filter((r) => !r.firewall).length;
  const kindsPresent = VPN_KINDS.filter((k) => graph?.edges.some((e) => e.kind === k));
  const hasBars = !!layout && layout.bars.length > 0;
  const shown: View = layout?.empty ? "table" : view;   // tunnels without a firewall have no picture: the table is all there is
  const folded = !!layout && layout.bars.some((b) => b.collapsed);

  return (
    <div>
      <PageHeader
        title={t("vpnOverview.title")}
        info={t("vpnOverview.intro")}
        actions={graph && rows.length > 0 && !layout?.empty ? <SegmentedControl label={t("vpnOverview.view")} value={view} onChange={setView} options={[{ value: "diagram", label: t("vpnOverview.viewDiagram") }, { value: "table", label: t("vpnOverview.viewTable") }]} /> : undefined}
      />

      {error && <div className="mb-4"><p role="alert" className="text-sm text-red-600">{error}</p><Button variant="ghost" onClick={load}>{t("vpnOverview.retry")}</Button></div>}
      {!graph && !error && <Card className="p-6"><Loading>{t("vpnOverview.loading")}</Loading></Card>}
      {graph && rows.length === 0 && <EmptyState icon={Network} title={t("vpnOverview.empty")} description={t("vpnOverview.emptyHint")} />}

      {graph && layout && rows.length > 0 && shown === "diagram" && (
        <Card className="p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-x-6 gap-y-2">
            <ul aria-label={t("vpnOverview.legend")} className="flex flex-wrap items-center gap-x-5 gap-y-1 text-sm text-slate-700">
              {kindsPresent.map((k) => <li key={k} className="inline-flex items-center gap-2"><KindSample kind={k} />{t(`vpnOverview.kind.${k}`)}</li>)}
            </ul>
            {hasBars && (
              <div className="flex gap-2">
                <Button variant="outline" onClick={() => setCollapsed(new Set())}>{t("vpnOverview.expandAll")}</Button>
                <Button variant="outline" onClick={() => setCollapsed(new Set(layout.bars.map((b) => b.id)))}>{t("vpnOverview.collapseAll")}</Button>
              </div>
            )}
          </div>
          {/* Scrollable region: focusable, so a keyboard user can scroll it. */}
          <div role="region" aria-label={t("vpnOverview.scrollRegion")} tabIndex={0} className="max-h-[70vh] overflow-auto rounded-lg border border-slate-200 bg-white">
            <VpnGraphView graph={graph} layout={layout} onToggle={toggle} />
          </div>
          <p className="mt-3 text-xs text-slate-500">{folded ? t("vpnOverview.foldedHint") : !layout.labelsAlways ? t("vpnOverview.labelsHint") : ""}</p>
          {unassigned > 0 && <p className="mt-1 text-xs text-slate-500">{t("vpnOverview.unassigned", { count: unassigned })}</p>}
        </Card>
      )}

      {graph && rows.length > 0 && shown === "table" && <VpnTable rows={rows} />}
    </div>
  );
}
