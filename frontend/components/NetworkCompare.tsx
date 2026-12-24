"use client";

import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Card } from "@/components/ui/Card";
import { EmptyState } from "@/components/ui/EmptyState";
import { Skeleton } from "@/components/ui/Skeleton";
import { DataTable } from "@/components/ui/DataTable";
import { Tooltip } from "@/components/ui/Tooltip";
import { api, ClusterNetworkDrift, NetworkDifference } from "@/lib/api";
import { HaSyncBanner } from "@/components/network/HaSyncNow";
import { KeaHaClusterRow } from "@/components/network/KeaHaClusterRow";
import { formatKey, formatSignature } from "@/lib/driftDisplay";
import { waitingForSync } from "@/lib/haSync";
import { compareHref } from "@/lib/networkSubpages";
import { CheckCircle2, Layers } from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";

const CATEGORY_TAB: Record<string, string> = {
  interfaces: "interfaces", vlans: "vlans", vips: "vips", gateways: "gateways", routes: "routes",
  dns_hosts: "dns", dns_forwards: "dns", dhcp_hosts: "dhcp", kea_subnets: "dhcp", kea_reservations: "dhcp",
  dhcp_ranges: "dhcp", dhcp_service: "dhcp", kea_ha: "dhcp",
};

/** One node's signature in the table. The DHCP service signature is "installed|enabled" as 1/0 digits ("1|0"): shown in words. */
function signatureText(category: string, signature: string, t: (key: string, params?: Record<string, string>) => string): string {
  if (category === "dhcp_service") {
    const code = signature.replace("|", "");
    return ["11", "10", "00"].includes(code) ? t(`network.compare.dhcpService.${code}`) : signature;
  }
  return formatSignature(category, signature, t);      // the others are written out with their labels (F-H8a)
}

/** The one state cell of a row: a difference; one that only lies on a node which gets the section by HA sync (WP-10), also when the
 *  entry was deleted on the sync source (P2-02/H-1); or such a row that has waited longer than the grace period (Q7-04): that one is
 *  a real difference again and raises the alarm. */
function StateBadge({ d, t, locale, graceHours, source }: {
  d: NetworkDifference; t: ReturnType<typeof useLanguage>["t"]; locale: string; graceHours?: number; source: string;
}) {
  if (d.status === "sync_overdue") {
    const since = d.since ? new Date(d.since).toLocaleString(locale) : "";
    return (
      <Tooltip content={t("network.compare.overdueHint", { since, hours: graceHours ?? "" })} focusable>
        <Badge tone="danger">{t("network.compare.overdue")}</Badge>
      </Tooltip>
    );
  }
  if (d.status === "sync_pending") {
    const deleted = d.reason === "deleted_on_source";
    const hosts = (d.sync_receivers ?? []).join(", ");
    return (
      <Tooltip content={deleted ? t("network.compare.pendingDeletedHint", { hosts, source }) : t("network.compare.pendingHint", { hosts })} focusable>
        <Badge tone="neutral">{deleted ? t("network.compare.pendingDeleted") : t("network.compare.pending")}</Badge>
      </Tooltip>
    );
  }
  return <Badge tone={d.status === "missing" ? "danger" : "warning"}>{d.status === "missing" ? t("network.compare.missing") : t("network.compare.different")}</Badge>;
}

/** Network configuration differences between the nodes of every HA cluster. */
export function NetworkCompare({ readOnly = false }: { readOnly?: boolean }) {
  const { t, locale, errorMessage } = useLanguage();
  const [clusters, setClusters] = useState<ClusterNetworkDrift[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [again, setAgain] = useState(0);      // after a sync that was started from here: read the comparison again

  useEffect(() => {
    api
      .getNetworkDrift()
      .then((d) => setClusters(d.clusters))
      .catch((e) => setError(errorMessage(e, "network.compare.loadFailed")));
  }, [errorMessage, again]);

  if (error) return <p className="text-sm text-red-600">{error}</p>;
  if (!clusters) return <Skeleton className="h-48 w-full" />;
  if (clusters.length === 0) return <EmptyState icon={Layers} title={t("network.compare.noClusters")} />;
  const real = (c: ClusterNetworkDrift) => c.differences.filter((d) => d.status !== "sync_pending").length;

  return (
    <div className="space-y-6">
      <p className="text-sm text-slate-600">{t("network.compare.intro")}</p>
      {clusters.map((c) => (
        <Card key={c.name}>
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3">
            <h2 className="text-sm font-semibold text-slate-700">
              {c.name} <span className="font-normal text-slate-500">({c.hosts.join(", ")})</span>
            </h2>
            {c.unreachable.length > 0 ? (
              <Badge tone="warning">{t("network.compare.unreachable", { hosts: c.unreachable.join(", ") })}</Badge>
            ) : c.differences.length === 0 ? (
              <Badge tone="success">
                <CheckCircle2 size={12} aria-hidden /> {t("network.compare.same")}
              </Badge>
            ) : (
              <span className="flex flex-wrap items-center gap-2">
                {real(c) > 0 && <Badge tone="danger">{t("network.compare.count", { count: real(c) })}</Badge>}
                {c.differences.length > real(c) && <Badge tone="neutral">{t("network.compare.pendingCount", { count: c.differences.length - real(c) })}</Badge>}
              </span>
            )}
          </div>
          {c.compared.map((name) => {
            // 1.46: rows that wait for a sync nobody started; the source firewall of the rows has the button
            const areas = c.host_ids?.[name] ? waitingForSync(c.differences, name) : [];
            // The banner stays mounted when nothing waits any more: it then shows no line, but keeps the result dialog of a sync the person started (F-K1).
            return c.host_ids?.[name] ? (
              <div key={`sync:${name}`} className={areas.length === 0 ? undefined : "px-5 pt-3"}>
                <HaSyncBanner hostId={c.host_ids[name]} hostName={name} areas={areas} readOnly={readOnly} onDone={() => setAgain((n) => n + 1)} />
              </div>
            ) : null;
          })}
          {c.differences.length > 0 && (
            // A comparison only makes sense side by side: on a phone the table scrolls (with an edge fade and a fixed first column).
            <DataTable
              bare
              mobile="scroll"
              label={c.name}
              rows={c.differences}
              rowKey={(d) => `${d.category}:${d.key}`}
              columns={[
                {
                  key: "category", header: t("network.compare.category"), priority: "primary", isTitle: true,
                  cell: (d) => (
                    <Link className="text-brand-600 hover:underline" href={compareHref(d.category, CATEGORY_TAB[d.category] ?? "interfaces")}>
                      {t(`network.compare.categories.${d.category}`)}
                    </Link>
                  ),
                },
                { key: "object", header: t("network.compare.object"), priority: "primary", mono: true, cell: (d) => formatKey(d.category, d.key, t) },
                {
                  key: "state", header: t("network.compare.state"), priority: "primary",
                  cell: (d) => <StateBadge d={d} t={t} locale={locale} graceHours={c.grace_hours} source={d.missing_from.join(", ")} />,
                },
                ...c.compared.map((h) => ({
                  key: `host:${h}`, header: h, priority: "primary" as const, mono: true,
                  cell: (d: (typeof c.differences)[number]) => (d.signatures[h] === undefined ? <span className="text-red-600">{t("network.compare.absent")}</span> : signatureText(d.category, d.signatures[h], t) || "✓"),
                })),
              ]}
            />
          )}
          <KeaHaClusterRow cluster={c.name} reloadKey={again} />
        </Card>
      ))}
    </div>
  );
}
