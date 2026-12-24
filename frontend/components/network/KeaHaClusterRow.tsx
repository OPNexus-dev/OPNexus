"use client";

// P2-09 (1.44 Phase 2): the line "Kea high availability" under the network comparison of one cluster: the checks across the nodes (same name on two
// nodes, peer lists that differ, HA on one node only, peer URLs that are no node address, lease skew, Kea missing from the HA sync). Configuration
// only. Shows nothing while the cluster has no Kea HA switched on (the answer has no findings then).
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { api } from "@/lib/api";
import { KeaHaCluster, KeaHaState } from "@/lib/dhcp";
import { useEffect, useState } from "react";
import { KeaHaFindingList } from "./DhcpKeaHa";
import { DhcpKeaHaState } from "./DhcpKeaHaState";

/** `reloadKey`: the page changes it after a sync or an apply started from it; the comparison and the state of the nodes are then read again (the old findings stay on screen meanwhile). */
export function KeaHaClusterRow({ cluster, reloadKey = 0 }: { cluster: string; reloadKey?: number }) {
  const { t } = useLanguage();
  const [data, setData] = useState<KeaHaCluster | null>(null);
  const [states, setStates] = useState<Record<string, KeaHaState>>({});
  useEffect(() => {
    let cancelled = false;
    Promise.resolve()
      .then(() => api.getKeaHaCluster(cluster))
      .then((d) => !cancelled && setData(d))
      .catch(() => !cancelled && setData(null));      // a hint card: when it cannot be read, the comparison above stands alone
    return () => {
      cancelled = true;
    };
  }, [cluster, reloadKey]);
  const haNodes = data ? data.nodes.filter((n) => n.kea_ha?.enabled) : [];
  // A cluster with HA on is shown even when the comparison has nothing to say (one node is down: the state of the other is what matters then).
  if (!data || (data.findings.length === 0 && haNodes.length === 0)) return null;
  const found = data.findings.filter((f) => f.passed === false).length;
  return (
    <section className="border-t border-slate-200" data-testid="kea-ha-cluster">
      <div className="flex flex-wrap items-center gap-2 px-5 py-3">
        <h3 className="text-sm font-semibold text-slate-700">{t("network.dhcp.keaHa.clusterTitle")}</h3>
        {found === 0 ? <Badge tone="success">{t("network.dhcp.checks.allOk")}</Badge> : <Badge tone="warning">{t("network.dhcp.keaHa.nFound", { n: found })}</Badge>}
      </div>
      <KeaHaFindingList findings={data.findings} testId="kea-ha-cluster-checks" />
      {/* 1.45 K4: the state of each node with HA on, read from its own Kea log (one call per node) */}
      {/* The partner value in a node's own log is only as old as that node's last change; with exactly two nodes the other one's own state is shown next to it. */}
      {haNodes.map((n) => {
        const other = haNodes.length === 2 ? haNodes.find((o) => o.host_id !== n.host_id) : undefined;
        return (
          <DhcpKeaHaState
            key={n.host_id}
            hostId={n.host_id}
            nodeName={n.host_name}
            stale={!!n.saved_batch}
            reloadKey={data}
            onState={(s) => setStates((prev) => ({ ...prev, [n.host_id]: s }))}
            partnerLive={other ? { name: other.host_name, state: states[other.host_id] ?? null } : undefined}
          />
        );
      })}
    </section>
  );
}
