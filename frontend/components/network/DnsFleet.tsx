"use client";

// DNS view of ALL firewalls (Netzwerk › DNS, switch "All firewalls"; 1.44, WP-12b). Three cards: one row per firewall with the counts of what its
// Unbound holds, the consistency hints (DnsConsistency.tsx, WP-19) and the host overrides of all firewalls with a search. All read from the cache
// the server keeps (refreshed every 15 minutes); nothing here asks a firewall. A firewall that could not be read stays in the table with the reason.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Column, DataTable } from "@/components/ui/DataTable";
import { FilterBar } from "@/components/ui/FilterBar";
import { SegmentedControl } from "@/components/ui/SegmentedControl";
import { Skeleton } from "@/components/ui/Skeleton";
import { api, ApiError } from "@/lib/api";
import { DNS_RECORD_LIMIT, DnsFleetRow, DnsRecordRow, DnsScope, aliasNames, fqdn } from "@/lib/dns";
import { ArrowRight } from "lucide-react";
import { useEffect, useState } from "react";
import { DnsConsistency } from "./DnsConsistency";
import { Note, ReadErrorBadge, SectionCard, ageText, useNow } from "./DnsBits";
import { Empty, dash } from "./shared";

/** "This firewall / All firewalls" in the page header (plan B8). */
export function DnsScopeToggle({ value, onChange }: { value: DnsScope; onChange: (scope: DnsScope) => void }) {
  const { t } = useLanguage();
  return (
    <SegmentedControl
      label={t("network.dns.scope.label")}
      value={value}
      onChange={onChange}
      options={[{ value: "host", label: t("network.dns.scope.host") }, { value: "fleet", label: t("network.dns.scope.fleet") }]}
    />
  );
}

const RECORD_SEARCH_DELAY_MS = 250;

export function DnsFleet({ onOpenHost }: { onOpenHost: (hostId: string) => void }) {
  const { t } = useLanguage();
  const now = useNow();
  const [rows, setRows] = useState<DnsFleetRow[] | null>(null);
  const [fleetError, setFleetError] = useState<"forbidden" | "failed" | null>(null);
  const [query, setQuery] = useState("");
  const [records, setRecords] = useState<DnsRecordRow[] | null>(null);
  const [recordsError, setRecordsError] = useState<"forbidden" | "failed" | null>(null);

  useEffect(() => {
    let cancelled = false;
    api
      .getDnsFleet()
      .then((r) => !cancelled && setRows(r))
      .catch((e) => !cancelled && setFleetError(e instanceof ApiError && e.status === 403 ? "forbidden" : "failed"));
    return () => {
      cancelled = true;
    };
  }, []);

  // The search asks the server (it sorts by name and caps at 500); typing waits a moment so every key does not make a request.
  useEffect(() => {
    let cancelled = false;
    const timer = setTimeout(() => {
      api
        .getDnsRecords(query.trim())
        .then((r) => !cancelled && (setRecords(r), setRecordsError(null)))
        .catch((e) => !cancelled && setRecordsError(e instanceof ApiError && e.status === 403 ? "forbidden" : "failed"));
    }, query === "" ? 0 : RECORD_SEARCH_DELAY_MS);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [query]);

  const hostColumns: Column<DnsFleetRow>[] = [
    { key: "host", header: t("network.dns.fleet.firewall"), priority: "primary", isTitle: true, sortable: true, sortValue: (r) => r.host_name, cell: (r) => r.host_name },
    {
      key: "unbound", header: t("network.dns.fleet.unbound"), priority: "primary",
      cell: (r) => r.unbound_enabled === null
        ? <Badge tone="neutral">{t("network.dns.fleet.unknown")}</Badge>
        : <Badge tone={r.unbound_enabled ? "success" : "neutral"}>{r.unbound_enabled ? t("network.dns.on") : t("network.dns.off")}</Badge>,
    },
    { key: "cluster", header: t("network.dns.fleet.cluster"), priority: "high", cell: (r) => r.cluster_name || dash },
    { key: "overrides", header: t("network.dns.fleet.overrides"), priority: "high", tabular: true, align: "right", sortable: true, sortValue: (r) => r.counts.overrides, cell: (r) => r.counts.overrides },
    { key: "aliases", header: t("network.dns.fleet.aliases"), priority: "medium", tabular: true, align: "right", cell: (r) => r.counts.aliases },
    { key: "forwards", header: t("network.dns.fleet.forwards"), priority: "medium", tabular: true, align: "right", cell: (r) => r.counts.forwards },
    { key: "dot", header: t("network.dns.fleet.dot"), priority: "medium", tabular: true, align: "right", cell: (r) => r.counts.dot },
    { key: "acls", header: t("network.dns.fleet.acls"), priority: "medium", tabular: true, align: "right", cell: (r) => r.counts.acls },
    { key: "blocklists", header: t("network.dns.fleet.blocklists"), priority: "medium", tabular: true, align: "right", cell: (r) => r.counts.blocklists },
    { key: "aclDefault", header: t("network.dns.fleet.aclDefault"), priority: "medium", cell: (r) => r.acl_default_action || dash },
    {
      key: "updated", header: t("network.dns.fleet.updated"), priority: "high",
      cell: (r) => (<span className="inline-flex flex-wrap items-center gap-1.5">{ageText(t, r.fetched_at, now)}<ReadErrorBadge error={r.error} /></span>),
    },
  ];

  const recordColumns: Column<DnsRecordRow>[] = [
    {
      key: "name", header: t("network.dns.fleet.name"), priority: "primary", isTitle: true,
      cell: (r) => {
        const aliases = aliasNames(r.override);
        return (
          <>
            {fqdn(r.override.hostname, r.override.domain) || dash}
            {!r.override.enabled && <Badge tone="neutral" className="ml-2">{t("common.statusDisabled")}</Badge>}
            {aliases.length > 0 && <div className="mt-0.5 text-xs font-normal text-slate-500 [overflow-wrap:anywhere]">{t("network.dns.aliasLine", { names: aliases.join(", ") })}</div>}
          </>
        );
      },
    },
    { key: "rr", header: t("network.field.rr"), priority: "high", cell: (r) => r.override.rr },
    { key: "server", header: t("network.field.server"), priority: "high", mono: true, cell: (r) => r.override.server || r.override.txtdata || dash },
    { key: "firewall", header: t("network.dns.fleet.firewall"), priority: "primary", cell: (r) => r.host_name },
    { key: "description", header: t("common.description"), priority: "medium", cell: (r) => r.override.description || dash },
  ];

  const hostCard = (
    <SectionCard id="dns-fleet" title={t("network.dns.fleet.title")} info={t("network.dns.fleet.info")}>
      {fleetError === "forbidden" ? <Note tone="warning" testId="dns-fleet-forbidden">{t("network.dns.forbidden")}</Note>
        : fleetError === "failed" ? <Note tone="warning" testId="dns-fleet-failed">{t("network.dns.loadFailed")}</Note>
        : rows === null ? <div className="p-5"><Skeleton className="h-24 w-full" /></div>
        : rows.length === 0 ? <Empty text={t("network.dns.fleet.noHosts")} />
        : (
          <DataTable
            bare
            label={t("network.dns.fleet.title")}
            rows={rows}
            rowKey={(r) => r.host_id}
            columns={hostColumns}
            actions={(r) => [{ key: "open", label: t("network.dns.fleet.open"), icon: ArrowRight, onSelect: () => onOpenHost(r.host_id) }]}
          />
        )}
    </SectionCard>
  );

  const limited = records !== null && records.length >= DNS_RECORD_LIMIT;
  const recordCard = (
    <SectionCard id="dns-records" title={t("network.dns.fleet.records")} info={t("network.dns.fleet.recordsInfo")}>
      {recordsError === "forbidden" ? <Note tone="warning" testId="dns-records-forbidden">{t("network.dns.forbidden")}</Note> : (
        <>
          <div className="border-b border-slate-200 px-5 py-3">
            <FilterBar
              search={{ value: query, onChange: setQuery, placeholder: t("network.dns.fleet.searchPlaceholder"), label: t("network.dns.fleet.search") }}
              trailing={records !== null ? <span className="text-sm text-slate-500" data-testid="dns-records-count">{t("network.dns.fleet.recordCount", { n: records.length })}</span> : undefined}
              onReset={query ? () => setQuery("") : undefined}
            />
          </div>
          {recordsError === "failed" ? <Note tone="warning" testId="dns-records-failed">{t("network.dns.loadFailed")}</Note>
            : records === null ? <div className="p-5"><Skeleton className="h-24 w-full" /></div>
            : records.length === 0 ? <Empty text={query.trim() ? t("network.dns.fleet.noMatch") : t("network.dns.fleet.noRecords")} />
            : (
              <>
                {limited && <Note tone="warning" testId="dns-records-limit">{t("network.dns.fleet.limit", { n: DNS_RECORD_LIMIT })}</Note>}
                <DataTable bare label={t("network.dns.fleet.records")} rows={records} rowKey={(r) => `${r.host_id}:${r.override.uuid}`} columns={recordColumns} mobile="list" />
              </>
            )}
        </>
      )}
    </SectionCard>
  );

  return (
    <div>
      {hostCard}
      <DnsConsistency />
      {recordCard}
    </div>
  );
}
