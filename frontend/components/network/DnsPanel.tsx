"use client";

// The sub-pages of Netzwerk › DNS for ONE firewall (1.44 WP-12b; split into sub-pages in 1.47, A-16: the fleet view is DnsFleet.tsx). Every card belongs to exactly one
// sub-page (lib/networkSubpages.ts holds the list, networkSubpagesCards.test.tsx pins "every card once, at most six per page"). What all sub-pages share (the
// "Updated" line, refresh, the HA banner, the cached inventory) is in DnsFrame.tsx, which the layout of the page keeps mounted:
//   - Entries (default):  the host overrides read live (a change shows at once) with the alias names from the inventory as a sub line, the host aliases, the CSV.
//   - Forwarding:         the generic lists of kind dns_forward / dns_dot (live) and the dnsmasq domain overrides.
//   - Access and blocklists: ACLs and blocklists from the cached inventory (read-only view) each next to the list that changes them.
//   - Settings:           the Unbound and dnsmasq switches (view), the buttons that change them, and "Who uses this firewall as DNS?" (the impact before a change).
//   - Diagnostics:        Unbound statistics and tests (WP-17), the 24 h course, the upstreams and the effective names.
// The inventory is read-only and may be older than the live lists; the frame says how old it is.
import { useLanguage } from "@/components/LanguageProvider";
import { NetworkObjectSection } from "@/components/NetworkObjectSection";
import { Badge, BadgeTone } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Column, DataTable } from "@/components/ui/DataTable";
import { FilterBar } from "@/components/ui/FilterBar";
import { Skeleton } from "@/components/ui/Skeleton";
import { HostNetwork } from "@/lib/api";
import { DnsAcl, DnsBlocklist, HostDns, SETTING_FLAGS, aliasesByOverride, isUnavailable, matchesHostRow } from "@/lib/dns";
import { currentSubPage } from "@/lib/networkSubpages";
import { Plus } from "lucide-react";
import { useSearchParams } from "next/navigation";
import { ReactNode, useEffect, useState } from "react";
import { DnsBlocklists } from "./DnsBlocklists";
import { DnsCoreUsage } from "./DnsCoreUsage";
import { DnsCsv } from "./DnsCsv";
import { DnsDiagnose } from "./DnsDiagnose";
import { DnsLiveDiag } from "./DnsLiveDiag";
import { DnsUsageHistory } from "./DnsUsageHistory";
import { DnsSettingsEdit, DnsWriteList } from "./DnsWritePanels";
import { InventoryState, inventoryState, useDnsFrame } from "./DnsFrame";
import { Note, OnOff, SectionCard, readErrorText } from "./DnsBits";
import { Empty, dash, objectActions } from "./shared";

const ACL_TONE: Record<string, BadgeTone> = { allow: "success", deny: "danger", refuse: "danger" };

/** One sub-page: a named section (no heading with the tab's name: the page already has its h1 and the strip) with its cards one under the other. */
function Page({ slug, children }: { slug: string; children: ReactNode }) {
  const { t } = useLanguage();
  const page = currentSubPage("dns", slug);
  return <section aria-label={page ? t(page.labelKey) : undefined} data-testid={`dns-page-${slug || "entries"}`}>{children}</section>;
}

/** The sub-page of the path segment (undefined = the default, Entries). An unknown slug shows nothing: the layout sends the browser to the right address. */
export function DnsPanel({ sub }: { sub?: string }) {
  switch (sub ?? "") {
    case "": return <EntriesPage />;
    case "forwards": return <ForwardsPage />;
    case "access": return <AccessPage />;
    case "settings": return <SettingsPage />;
    case "diagnostics": return <DiagnosticsPage />;
    default: return null;
  }
}

function EntriesPage() {
  const { t } = useLanguage();
  const { network, onChange, readOnly, reloadKey, dns, loadError } = useDnsFrame();
  const slot = { network, onChange, readOnly, reloadKey };
  // The global search opens this page with ?host=<firewall>&q=<name> (WP-13): `q` is the start value of the filter above the entries. The URL is only
  // read, never written; a new search while the page is open (another `q`) replaces what is typed.
  const urlQuery = useSearchParams()?.get("q") ?? "";
  const [filter, setFilter] = useState(urlQuery);
  useEffect(() => setFilter(urlQuery), [urlQuery]);

  const aliases = dns ? aliasesByOverride(dns.overrides) : new Map<string, string[]>();
  // An alias name is only known from the inventory: while it loads, a filter would wrongly show "no match" for a name that is an alias.
  const aliasesPending = !!filter.trim() && !dns && !loadError;
  const shown = network.dns_hosts.filter((d) => matchesHostRow(d, aliases.get(d.uuid) ?? [], filter));

  type Row = HostNetwork["dns_hosts"][number];
  const edit = objectActions("dns_host", onChange, readOnly, t);
  const columns: Column<Row>[] = [
    {
      key: "hostname", header: t("network.field.hostname"), priority: "primary", isTitle: true,
      cell: (d) => (
        <>
          {d.hostname}{!d.enabled && <Badge tone="neutral" className="ml-2">{t("common.statusDisabled")}</Badge>}
          {aliases.has(d.uuid) && (
            <div className="mt-0.5 text-xs font-normal text-slate-500 [overflow-wrap:anywhere]">{t("network.dns.aliasLine", { names: aliases.get(d.uuid)!.join(", ") })}</div>
          )}
        </>
      ),
    },
    { key: "domain", header: t("network.field.domain"), priority: "high", cell: (d) => d.domain },
    { key: "rr", header: t("network.field.rr"), priority: "medium", cell: (d) => d.record_type },
    { key: "server", header: t("network.field.server"), priority: "high", mono: true, cell: (d) => d.server || dash },
    { key: "description", header: t("common.description"), priority: "medium", cell: (d) => d.description || dash },
  ];

  return (
    <Page slug="">
      <SectionCard
        id="dns-entries"
        title={t("network.dns.entries")}
        info={t("network.dns.entriesInfo")}
        action={
          <Button variant="outline" disabled={readOnly} onClick={() => onChange({ kind: "dns_host", action: "add" })}>
            <Plus size={16} />
            {t("network.rowAdd")}
          </Button>
        }
      >
        {network.dns_hosts.length === 0 ? (
          <Empty text={t("network.empty")} />
        ) : (
          <>
            <div className="border-b border-slate-200 px-5 py-3">
              <FilterBar
                search={{ value: filter, onChange: setFilter, placeholder: t("network.dns.filter.placeholder"), label: t("network.dns.filter.label") }}
                onReset={filter ? () => setFilter("") : undefined}
              />
            </div>
            {aliasesPending ? <div className="p-5"><Skeleton className="h-16 w-full" /></div>
              : shown.length === 0 ? <Empty text={t("network.dns.filter.noMatch")} />
              : <DataTable bare label={t("network.dns.entries")} rows={shown} rowKey={(d) => d.uuid} columns={columns} actions={(d) => edit(d.uuid)} />}
          </>
        )}
      </SectionCard>
      <DnsWriteList {...slot} kind="dns_host_alias" />
      <DnsCsv {...slot} />
    </Page>
  );
}

function ForwardsPage() {
  const { t } = useLanguage();
  const { network, onChange, readOnly, reloadKey } = useDnsFrame();
  const hostId = network.host_id;
  return (
    <Page slug="forwards">
      <Card id="dns-forwards" className="mb-4 scroll-mt-4 overflow-hidden">
        <NetworkObjectSection hostId={hostId} kind="dns_forward" title={t("network.kinds.dns_forward")} reloadKey={reloadKey} readOnly={readOnly} onChange={onChange} />
      </Card>
      <Card id="dns-dot" className="mb-4 scroll-mt-4 overflow-hidden">
        <NetworkObjectSection hostId={hostId} kind="dns_dot" title={t("network.kinds.dns_dot")} reloadKey={reloadKey} readOnly={readOnly} onChange={onChange} />
      </Card>
      <DnsWriteList network={network} onChange={onChange} readOnly={readOnly} reloadKey={reloadKey} kind="dnsmasq_domain" />
    </Page>
  );
}

/** What stands in the place of the cards that show the inventory while it is missing (no right, failed, never read, still loading). */
function InventoryNotice({ state }: { state: InventoryState }) {
  const { t } = useLanguage();
  const { dns } = useDnsFrame();
  if (state === "forbidden") return <Card className="mb-4 overflow-hidden"><Note tone="warning" testId="dns-forbidden">{t("network.dns.forbidden")}</Note></Card>;
  if (state === "failed") return <Card className="mb-4 overflow-hidden"><Note tone="warning" testId="dns-failed">{t("network.dns.loadFailed")}</Note></Card>;
  if (state === "loading") return <Skeleton className="mb-4 h-40 w-full" />;
  if (state === "never") {
    return (
      <Card className="mb-4 overflow-hidden">
        <Note tone="warning" testId="dns-never-read">{t("network.dns.neverReadReason", { reason: readErrorText(t, dns!.error) || t("network.dns.readError.unknown") })}</Note>
      </Card>
    );
  }
  return null;
}

function AccessPage() {
  const { network, onChange, readOnly, reloadKey, dns, loadError } = useDnsFrame();
  const state = inventoryState(dns, loadError);
  const slot = { network, onChange, readOnly, reloadKey };
  const view = state === "ok" ? dns : null;
  return (
    <Page slug="access">
      <InventoryNotice state={state} />
      {view && <AclCard dns={view} />}
      <DnsWriteList {...slot} kind="dns_acl" />
      {view && <BlocklistCard dns={view} />}
      <DnsBlocklists {...slot} dns={dns} />
      <DnsWriteList {...slot} kind="dns_dnsbl" />
    </Page>
  );
}

function SettingsPage() {
  const { network, onChange, readOnly, reloadKey, dns, loadError } = useDnsFrame();
  const state = inventoryState(dns, loadError);
  return (
    <Page slug="settings">
      <InventoryNotice state={state} />
      {state === "ok" && <SettingsCard dns={dns!} />}
      <DnsSettingsEdit onChange={onChange} readOnly={readOnly} />
      <DnsCoreUsage hostId={network.host_id} reloadKey={reloadKey} />
    </Page>
  );
}

function DiagnosticsPage() {
  const { network, onChange, readOnly, reloadKey, dns } = useDnsFrame();
  const slot = { network, onChange, readOnly, dns, reloadKey };
  return (
    <Page slug="diagnostics">
      <DnsDiagnose hostId={network.host_id} dns={dns} />
      <DnsUsageHistory hostId={network.host_id} reloadKey={reloadKey} />
      <DnsLiveDiag {...slot} />
    </Page>
  );
}

function Unavailable() {
  const { t } = useLanguage();
  return <Note testId="dns-unavailable">{t("network.dns.unavailable")}</Note>;
}

function AclCard({ dns }: { dns: HostDns }) {
  const { t } = useLanguage();
  const unavailable = isUnavailable(dns, "acls");
  const columns: Column<DnsAcl>[] = [
    {
      key: "name", header: t("network.field.name"), priority: "primary", isTitle: true,
      cell: (a) => (<>{a.name}{!a.enabled && <Badge tone="neutral" className="ml-2">{t("common.statusDisabled")}</Badge>}</>),
    },
    { key: "action", header: t("network.dns.col.action"), priority: "primary", cell: (a) => <Badge tone={ACL_TONE[a.action] ?? "neutral"}>{a.action || dash}</Badge> },
    { key: "networks", header: t("network.dns.col.networks"), priority: "high", mono: true, cell: (a) => (a.networks.length ? a.networks.join(", ") : dash) },
    { key: "description", header: t("common.description"), priority: "medium", cell: (a) => a.description || dash },
  ];
  const fallback = dns.settings?.acl_default_action;
  return (
    <SectionCard
      id="dns-acls"
      title={t("network.dns.acls")}
      info={t("network.dns.aclsInfo")}
      action={fallback ? <Badge tone={ACL_TONE[fallback] ?? "neutral"}>{t("network.dns.aclDefault", { action: fallback })}</Badge> : undefined}
    >
      {unavailable ? <Unavailable /> : dns.acls.length === 0 ? <Empty text={t("network.dns.noAcls")} /> : (
        <DataTable bare label={t("network.dns.acls")} rows={dns.acls} rowKey={(a) => a.uuid} columns={columns} />
      )}
    </SectionCard>
  );
}

function BlocklistCard({ dns }: { dns: HostDns }) {
  const { t } = useLanguage();
  const unavailable = isUnavailable(dns, "blocklists");
  const columns: Column<DnsBlocklist>[] = [
    {
      key: "description", header: t("common.description"), priority: "primary", isTitle: true,
      cell: (b) => (<>{b.description || dash}{!b.enabled && <Badge tone="neutral" className="ml-2">{t("common.statusDisabled")}</Badge>}</>),
    },
    { key: "types", header: t("network.dns.col.types"), priority: "high", tabular: true, cell: (b) => b.types.length },
    { key: "custom", header: t("network.dns.col.customLists"), priority: "medium", tabular: true, cell: (b) => b.custom_lists },
    { key: "allow", header: t("network.dns.col.allowlist"), priority: "medium", tabular: true, cell: (b) => b.allowlist_count },
    { key: "block", header: t("network.dns.col.blocklist"), priority: "medium", tabular: true, cell: (b) => b.blocklist_count },
    { key: "wildcard", header: t("network.dns.col.wildcard"), priority: "medium", tabular: true, cell: (b) => b.wildcard_count },
    { key: "nets", header: t("network.dns.col.sourceNets"), priority: "medium", mono: true, cell: (b) => (b.source_nets.length ? b.source_nets.join(", ") : dash) },
  ];
  return (
    <SectionCard
      id="dns-blocklists"
      title={t("network.dns.blocklists")}
      info={t("network.dns.blocklistsInfo")}
    >
      {unavailable ? <Unavailable /> : dns.blocklists.length === 0 ? <Empty text={t("network.dns.noBlocklists")} /> : (
        <DataTable bare label={t("network.dns.blocklists")} rows={dns.blocklists} rowKey={(b) => b.uuid} columns={columns} />
      )}
    </SectionCard>
  );
}

function Setting({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs text-slate-500">{label}</dt>
      <dd className="mt-0.5 text-sm text-slate-800 [overflow-wrap:anywhere]">{children}</dd>
    </div>
  );
}

function SettingsCard({ dns }: { dns: HostDns }) {
  const { t } = useLanguage();
  const s = dns.settings;
  const grid = "grid grid-cols-1 gap-x-6 gap-y-3 px-5 py-4 sm:grid-cols-2 lg:grid-cols-3";
  return (
    <SectionCard id="dns-settings" title={t("network.dns.settings")} info={t("network.dns.settingsInfo")}>
      {isUnavailable(dns, "settings") || !s ? <Unavailable /> : (
        <dl className={grid} data-testid="dns-settings">
          {SETTING_FLAGS.map((key) => (
            <Setting key={key} label={t(`network.dns.setting.${key}`)}>
              <OnOff value={s[key]} />
              {key === "rebind_protection" && s.rebind_protection && <span className="ml-2 text-slate-500">{t("network.dns.privateRanges", { n: s.privateaddress_count })}</span>}
            </Setting>
          ))}
          <Setting label={t("network.dns.setting.port")}>{s.port ?? dash}</Setting>
          <Setting label={t("network.dns.setting.active_interfaces")}>{s.active_interfaces.length ? s.active_interfaces.join(", ") : t("network.dns.allInterfaces")}</Setting>
          <Setting label={t("network.dns.setting.regdhcpdomain")}>{s.regdhcpdomain || dash}</Setting>
          <Setting label={t("network.dns.setting.acl_default_action")}>{s.acl_default_action || dash}</Setting>
        </dl>
      )}
      {dns.dnsmasq ? (
        <div className="border-t border-slate-200">
          <h3 className="px-5 pt-3 text-xs font-semibold uppercase tracking-wide text-slate-500">{t("network.dns.dnsmasq")}</h3>
          <dl className={grid} data-testid="dns-dnsmasq">
            <Setting label={t("network.dns.setting.dnsmasq_enabled")}><OnOff value={dns.dnsmasq.enabled} /></Setting>
            <Setting label={t("network.dns.setting.port")}>{dns.dnsmasq.port ?? dash}</Setting>
            <Setting label={t("network.dns.setting.regdhcp")}><OnOff value={dns.dnsmasq.regdhcp} /></Setting>
            <Setting label={t("network.dns.setting.regdhcpstatic")}><OnOff value={dns.dnsmasq.regdhcpstatic} /></Setting>
          </dl>
        </div>
      ) : isUnavailable(dns, "dnsmasq") ? (
        <div className="border-t border-slate-200"><Unavailable /></div>
      ) : null}
    </SectionCard>
  );
}
