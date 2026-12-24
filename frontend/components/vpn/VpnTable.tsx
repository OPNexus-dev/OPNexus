"use client";

import Link from "next/link";
import { Badge } from "@/components/ui/Badge";
import { DataTable } from "@/components/ui/DataTable";
import { useLanguage } from "@/components/LanguageProvider";
import type { VpnRow } from "@/lib/vpnOverview";
import { KindSample } from "@/components/vpn/VpnGraph";

/** The same tunnels as the diagram, as a table (the alternative for screen readers, keyboard users and big fleets). Also lists tunnels without a firewall. */
export function VpnTable({ rows }: { rows: VpnRow[] }) {
  const { t } = useLanguage();
  const kind = (row: VpnRow) => t(`vpnOverview.kind.${row.kind}`);
  return (
    <DataTable
      rows={rows}
      rowKey={(row) => row.id}
      label={t("vpnOverview.tableCaption")}
      mobile="list"
      columns={[
        { key: "kind", header: t("vpnOverview.colKind"), priority: "primary", sortable: true, sortValue: kind, cell: (row) => <span className="inline-flex items-center gap-2"><KindSample kind={row.kind} />{kind(row)}</span> },
        { key: "name", header: t("vpnOverview.colName"), priority: "primary", isTitle: true, sortable: true, sortValue: (row) => row.name, cell: (row) => <Link className="text-brand-600 hover:underline" href={row.href}>{row.name}</Link> },
        { key: "firewall", header: t("vpnOverview.colFirewall"), priority: "primary", sortable: true, sortValue: (row) => row.firewall?.label ?? "", cell: (row) => !row.firewall ? <span className="text-slate-500">{t("vpnOverview.notAssigned")}</span> : row.firewall.href ? <Link className="text-brand-600 hover:underline" href={row.firewall.href}>{row.firewall.label}</Link> : row.firewall.label },
        { key: "counterpart", header: t("vpnOverview.colCounterpart"), priority: "high", sortable: true, sortValue: (row) => row.counterpart?.label ?? "", cell: (row) => row.counterpart ? (row.counterpart.clients ? `${t("vpnOverview.clients")} ${row.counterpart.label}` : row.counterpart.label) : <span className="text-slate-500">—</span> },
        { key: "detail", header: t("vpnOverview.colDetail"), priority: "medium", mono: true, cell: (row) => row.detail || "—" },
        { key: "state", header: t("vpnOverview.colState"), priority: "high", cell: (row) => <Badge tone={row.enabled ? "success" : "neutral"}>{t(row.enabled ? "vpnOverview.on" : "vpnOverview.off")}</Badge> },
      ]}
    />
  );
}
