"use client";

// P2-09 (1.44 Phase 2): the line "Kea high availability" under the network comparison of one cluster: the checks across the nodes (same name on two
// nodes, peer lists that differ, HA on one node only, peer URLs that are no node address, lease skew, Kea missing from the HA sync). Configuration
// only. Shows nothing while the cluster has no Kea HA switched on (the answer has no findings then).
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { api } from "@/lib/api";
import { KeaHaCluster } from "@/lib/dhcp";
import { useEffect, useState } from "react";
import { KeaHaFindingList } from "./DhcpKeaHa";

export function KeaHaClusterRow({ cluster }: { cluster: string }) {
  const { t } = useLanguage();
  const [data, setData] = useState<KeaHaCluster | null>(null);
  useEffect(() => {
    let cancelled = false;
    Promise.resolve()
      .then(() => api.getKeaHaCluster(cluster))
      .then((d) => !cancelled && setData(d))
      .catch(() => !cancelled && setData(null));      // a hint card: when it cannot be read, the comparison above stands alone
    return () => {
      cancelled = true;
    };
  }, [cluster]);
  if (!data || data.findings.length === 0) return null;
  const found = data.findings.filter((f) => f.passed === false).length;
  return (
    <section className="border-t border-slate-200" data-testid="kea-ha-cluster">
      <div className="flex flex-wrap items-center gap-2 px-5 py-3">
        <h3 className="text-sm font-semibold text-slate-700">{t("network.dhcp.keaHa.clusterTitle")}</h3>
        {found === 0 ? <Badge tone="success">{t("network.dhcp.checks.allOk")}</Badge> : <Badge tone="warning">{t("network.dhcp.keaHa.nFound", { n: found })}</Badge>}
      </div>
      <KeaHaFindingList findings={data.findings} testId="kea-ha-cluster-checks" />
    </section>
  );
}
