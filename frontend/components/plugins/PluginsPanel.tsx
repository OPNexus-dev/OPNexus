"use client";

// "Plugins" tab of Plugins and IDS (1.46, P2, A6a): the plugin x firewall matrix with a filter "only differences", the differences inside HA pairs, and
// a note for every firewall that could not be read ("right missing" is its own state with the OPNsense right named, never swallowed). Read only.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Column, DataTable } from "@/components/ui/DataTable";
import { FilterBar } from "@/components/ui/FilterBar";
import { Skeleton } from "@/components/ui/Skeleton";
import { Note, SectionCard } from "@/components/network/DnsBits";
import { PluginCell, PluginFleet, PluginHost, PluginRow, ReadReason, visiblePluginRows } from "@/lib/plugins";
import { Lock } from "lucide-react";
import { useState } from "react";
import { FindingList, pairFindingText } from "./Findings";

export function privilegeName(t: (key: string) => string, id: string): string {
  return id === "page-services-ids" ? t("plugins.privilege.ids") : t("plugins.privilege.firmware");
}

/** One line per firewall that could not be read: which, and why (the right that is missing, or "not readable"). */
export function UnreadableNotes({ hosts, privilege }: { hosts: { host_name: string; status: string; privilege: string | null; reason?: ReadReason | null }[]; privilege: string }) {
  const { t } = useLanguage();
  const forbidden = hosts.filter((h) => h.status === "forbidden");
  const broken = hosts.filter((h) => h.status === "unavailable");
  // One line per cause: a firewall that waits for the package mirror (timeout) needs another hint than one that cannot be reached at all.
  const causes = (["timeout", "connect", "http", "other"] as const)
    .map((cause) => ({ cause, names: broken.filter((h) => (h.reason === "timeout" || h.reason === "connect" || h.reason === "http" ? h.reason : "other") === cause).map((h) => h.host_name) }))
    .filter((c) => c.names.length > 0);
  return (
    <>
      {forbidden.length > 0 && (
        <Note tone="warning" testId="plugins-forbidden">
          {t("plugins.read.forbiddenHint", { hosts: forbidden.map((h) => h.host_name).join(", "), name: privilegeName(t, privilege), id: privilege })}
        </Note>
      )}
      {causes.map((c) => (
        <Note key={c.cause} tone="warning" testId={`plugins-unavailable-${c.cause}`}>{t(c.cause === "other" ? "plugins.read.unavailableHint" : `plugins.read.${c.cause}Hint`, { hosts: c.names.join(", ") })}</Note>
      ))}
    </>
  );
}

function CellView({ cell, host, partnerMissing }: { cell: PluginCell | undefined; host: PluginHost; partnerMissing: boolean }) {
  const { t } = useLanguage();
  if (host.status === "forbidden") return <Badge tone="warning">{t("plugins.read.forbidden")}</Badge>;
  if (!cell || cell.state === "unknown") return <Badge tone="neutral">{t("plugins.cell.unknown")}</Badge>;
  if (cell.state === "installed") {
    return (
      <span className="inline-flex items-center gap-1 font-mono text-xs text-slate-800">
        <span className="sr-only">{t("plugins.cell.installed")} </span>
        {cell.version || "✓"}
        {cell.locked && <Lock size={12} aria-label={t("plugins.cell.locked")} className="text-slate-500" />}
      </span>
    );
  }
  if (cell.state === "configured_missing") return <Badge tone="warning">{t("plugins.cell.configuredMissing")}</Badge>;
  return partnerMissing
    ? <Badge tone="warning">{t("plugins.cell.missing")}</Badge>
    : <span className="text-slate-400"><span aria-hidden="true">—</span><span className="sr-only">{t("plugins.cell.absent")}</span></span>;
}

export function PluginsPanel({ fleet, error }: { fleet: PluginFleet | null; error: boolean }) {
  const { t } = useLanguage();
  const [query, setQuery] = useState("");
  const [onlyDiffs, setOnlyDiffs] = useState(false);

  if (error) return <Note tone="warning" testId="plugins-failed">{t("plugins.loadFailed")}</Note>;
  if (!fleet) return <div className="p-5"><Skeleton className="h-32 w-full" /></div>;

  const rows = visiblePluginRows(fleet.plugins, onlyDiffs, query);
  const hasPair = fleet.hosts.some((h) => h.cluster_name && fleet.hosts.filter((o) => o.cluster_name === h.cluster_name).length >= 2);

  // The nodes of a pair that lack a plugin their partner has: only these empty cells are shown as "Missing", an empty cell elsewhere is just empty.
  const missingOn = new Set(fleet.findings.filter((f) => f.kind === "missing").flatMap((f) => f.hosts.filter((h) => h.state !== "installed").map((h) => `${f.plugin}|${h.host_id}`)));

  const columns: Column<PluginRow>[] = [
    {
      key: "name", header: t("plugins.matrix.plugin"), priority: "primary", isTitle: true, sortable: true, sortValue: (r) => r.name,
      cell: (r) => (<><span className="font-mono text-xs">{r.name}</span>{r.comment && <div className="mt-0.5 text-xs font-normal text-slate-500 [overflow-wrap:anywhere]">{r.comment}</div>}</>),
    },
    ...fleet.hosts.map<Column<PluginRow>>((h) => ({
      key: `h-${h.host_id}`, header: h.host_name, priority: "primary",
      cell: (r) => <CellView cell={r.cells[h.host_id]} host={h} partnerMissing={missingOn.has(`${r.name}|${h.host_id}`)} />,
    })),
    {
      key: "flags", header: t("plugins.matrix.differences"), priority: "primary",
      cell: (r) => r.flags.length === 0 ? <span className="text-slate-400">—</span> : (
        <span className="inline-flex flex-wrap gap-1">
          {r.flags.map((f) => <Badge key={f} tone={f === "fleet_version" ? "neutral" : "warning"}>{t(`plugins.flag.${f}`)}</Badge>)}
        </span>
      ),
    },
  ];

  const pairItems = fleet.findings.map((f, i) => ({ key: `${f.cluster_name}:${f.kind}:${f.plugin}:${i}`, text: pairFindingText(t, f), cluster: f.cluster_name }));

  return (
    <div>
      <SectionCard id="plugin-pairs" title={t("plugins.pair.title")} info={t("plugins.pair.info")}>
        {pairItems.length > 0 ? <FindingList items={pairItems} testId="plugin-pair-findings" />
          : <Note testId="plugin-pair-none">{hasPair ? t("plugins.pair.none") : t("plugins.pair.noPairs")}</Note>}
      </SectionCard>
      <SectionCard id="plugin-matrix" title={t("plugins.matrix.title")} info={t("plugins.matrix.info")}>
        <UnreadableNotes hosts={fleet.hosts} privilege={fleet.privilege} />
        <div className="border-b border-slate-200 px-5 py-3">
          <FilterBar
            search={{ value: query, onChange: setQuery, placeholder: t("plugins.matrix.searchPlaceholder"), label: t("plugins.matrix.search") }}
            filters={[{
              key: "view", label: t("plugins.matrix.view"), value: onlyDiffs ? "diff" : "", onChange: (v) => setOnlyDiffs(v === "diff"), allLabel: t("plugins.matrix.all"),
              options: [{ value: "diff", label: t("plugins.matrix.onlyDiffs") }],
            }]}
            trailing={<span className="text-sm text-slate-500" data-testid="plugin-count">{t("plugins.matrix.count", { n: rows.length })}</span>}
            onReset={query || onlyDiffs ? () => { setQuery(""); setOnlyDiffs(false); } : undefined}
          />
        </div>
        {fleet.hosts.length === 0 ? <Note>{t("plugins.noHosts")}</Note>
          : rows.length === 0 ? <Note testId="plugin-empty">{query || onlyDiffs ? t("plugins.matrix.noMatch") : t("plugins.matrix.empty")}</Note>
          : <DataTable bare mobile="scroll" scrollHint={t("plugins.matrix.scrollHint")} label={t("plugins.matrix.title")} rows={rows} rowKey={(r) => r.name} columns={columns} />}
      </SectionCard>
    </div>
  );
}

