"use client";

// DNS view of Netzwerk › DNS for ONE firewall (1.44, WP-12b; the fleet view is DnsFleet.tsx). Stacked cards with jump chips (plan B8):
//   - Entries: the host overrides, read live (so a change shows at once) with the alias names from the inventory as a sub line; the write
//     actions are the ones of the page (kind dns_host).
//   - Forwards and DNS over TLS: the generic lists of kind dns_forward / dns_dot (live, with write actions, WP-01).
//   - Access lists, blocklists and settings: the counts and the overview come from the cached inventory (the cards that change them are in DnsWritePanels.tsx) (GET /hosts/{id}/dns, refreshed every 15 minutes).
//   - Diagnostics (WP-17, DnsDiagnose.tsx): Unbound statistics, name test on several firewalls, forward test, blocklist test.
// The inventory is read-only and may be older than the live lists; the header says how old it is and offers "Refresh now" (the server answers
// from its copy when the firewall was read less than a minute ago).
import { useLanguage } from "@/components/LanguageProvider";
import { NetworkObjectSection } from "@/components/NetworkObjectSection";
import { Badge, BadgeTone } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Column, DataTable } from "@/components/ui/DataTable";
import { FilterBar } from "@/components/ui/FilterBar";
import { Skeleton } from "@/components/ui/Skeleton";
import { InfoTip } from "@/components/ui/Tooltip";
import { api, ApiError, HostNetwork } from "@/lib/api";
import {
  DnsAcl, DnsBlocklist, HostDns, SETTING_FLAGS, aliasesByOverride, isThrottledAnswer, isUnavailable, matchesHostRow, neverRead, sectionCounts, throttleRemaining,
} from "@/lib/dns";
import { WaitingArea, waitingForSync } from "@/lib/haSync";
import { Plus, RefreshCw } from "lucide-react";
import { useSearchParams } from "next/navigation";
import { ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { DnsBlocklists } from "./DnsBlocklists";
import { DnsCoreUsage } from "./DnsCoreUsage";
import { DnsCsv } from "./DnsCsv";
import { DnsDiagnose } from "./DnsDiagnose";
import { DnsLiveDiag } from "./DnsLiveDiag";
import { DnsUsageHistory } from "./DnsUsageHistory";
import { DnsWritePanels } from "./DnsWritePanels";
import { JumpChip, Note, OnOff, ReadErrorBadge, SectionCard, ageText, readErrorText, useNow } from "./DnsBits";
import { HaSyncBanner } from "./HaSyncNow";
import { Empty, TableProps, dash, objectActions } from "./shared";

type LoadError = "forbidden" | "failed";
type Notice = { tone: "info" | "warning" | "success"; text: string };

const ACL_TONE: Record<string, BadgeTone> = { allow: "success", deny: "danger", refuse: "danger" };

export function DnsPanel({ network, onChange, readOnly, reloadKey = 0 }: TableProps & { reloadKey?: number }) {
  const { t, errorMessage } = useLanguage();
  const hostId = network.host_id;
  const now = useNow();
  const [dns, setDns] = useState<HostDns | null>(null);
  const [loadError, setLoadError] = useState<LoadError | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [notice, setNotice] = useState<Notice | null>(null);
  const dnsRef = useRef<HostDns | null>(null);
  dnsRef.current = dns;
  // The global search opens this page with ?host=<firewall>&q=<name> (WP-13): `q` is the start value of the filter above the entries. The URL is only
  // read, never written; a new search while the page is open (another `q`) replaces what is typed.
  const urlQuery = useSearchParams()?.get("q") ?? "";
  const [filter, setFilter] = useState(urlQuery);
  useEffect(() => setFilter(urlQuery), [urlQuery]);

  const fail = useCallback((e: unknown): LoadError => (e instanceof ApiError && e.status === 403 ? "forbidden" : "failed"), []);

  useEffect(() => {
    let cancelled = false;
    setDns(null);
    setLoadError(null);
    setNotice(null);
    api
      .getHostDns(hostId)
      .then((d) => !cancelled && setDns(d))
      .catch((e) => !cancelled && setLoadError(fail(e)));
    return () => {
      cancelled = true;
    };
  }, [hostId, fail]);

  // 1.46: rows that wait for a sync nobody started (saving on the sync source starts none): a standing line with the button. The comparison reads both nodes of the
  // cluster of this firewall (nothing for a single firewall), so it is asked in the background and never holds the page.
  const [waiting, setWaiting] = useState<WaitingArea[]>([]);
  const [waitingKey, setWaitingKey] = useState(0);
  useEffect(() => {
    let cancelled = false;
    Promise.resolve()
      .then(() => api.getNetworkDrift(hostId))
      .then((d) => !cancelled && setWaiting(d.clusters.flatMap((c) => waitingForSync(c.differences, network.host_name)).filter((a) => a.item === "unbound")))
      .catch(() => !cancelled && setWaiting([]));
    return () => {
      cancelled = true;
    };
  }, [hostId, network.host_name, reloadKey, waitingKey]);

  // After a change on this page the alias lines would be up to 15 minutes old: read again (the server may answer from its copy, that is fine).
  const firstKey = useRef(reloadKey);
  useEffect(() => {
    if (reloadKey === firstKey.current) return;
    firstKey.current = reloadKey;
    api.refreshHostDns(hostId).then((d) => setDns(d)).catch(() => undefined);
  }, [reloadKey, hostId]);

  async function refresh() {
    setRefreshing(true);
    setNotice(null);
    const before = dnsRef.current;
    try {
      const next = await api.refreshHostDns(hostId);
      setDns(next);
      setLoadError(null);
      if (isThrottledAnswer(before, next)) {
        const seconds = throttleRemaining(next.fetched_at, Date.now());
        setNotice({ tone: "info", text: seconds > 0 ? t("network.dns.throttled", { s: seconds }) : t("network.dns.throttledSoon") });
      } else if (next.error) {
        setNotice({ tone: "warning", text: t("network.dns.refreshFailed", { reason: readErrorText(t, next.error) }) });
      } else {
        setNotice({ tone: "success", text: t("network.dns.refreshed") });
      }
    } catch (e) {
      if (e instanceof ApiError && e.status === 429) setNotice({ tone: "info", text: t("network.dns.throttledSoon") });
      else if (e instanceof ApiError && e.status === 403) setLoadError("forbidden");
      else setNotice({ tone: "warning", text: errorMessage(e, "network.dns.loadFailed") });
    } finally {
      setRefreshing(false);
    }
  }

  const aliases = dns ? aliasesByOverride(dns.overrides) : new Map<string, string[]>();
  // An alias name is only known from the inventory: while it loads, a filter would wrongly show "no match" for a name that is an alias.
  const aliasesPending = !!filter.trim() && !dns && !loadError;
  const shown = network.dns_hosts.filter((d) => matchesHostRow(d, aliases.get(d.uuid) ?? [], filter));
  const counts = dns ? sectionCounts(dns, network.dns_hosts.length) : null;
  const noData = !!dns && neverRead(dns);

  // Mount points of 1.44 Phase 2 (P2-00): empty until their package; each package changes its own file only.
  const slot = { network, onChange, readOnly, dns, reloadKey };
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
    <div>
      {/* Stand and refresh */}
      <div className="mb-4 flex flex-wrap items-center gap-x-4 gap-y-2">
        {loadError !== "forbidden" && (
          <>
            <span className="flex items-center gap-1.5 text-sm text-slate-600" data-testid="dns-age">
              {dns ? t("network.dns.updated", { age: ageText(t, dns.fetched_at, now) }) : loadError ? t("network.dns.neverRead") : t("common.loading")}
              <InfoTip text={t("network.dns.updatedInfo")} label={t("network.dns.updatedInfoLabel")} />
            </span>
            {dns?.source === "search_fallback" && (
              <Badge tone="warning" title={t("network.dns.fallbackInfo")}>{t("network.dns.fallback")}</Badge>
            )}
            {dns && <ReadErrorBadge error={dns.error} />}
            <Button variant="outline" onClick={refresh} loading={refreshing} aria-label={t("network.dns.refresh")}>
              {!refreshing && <RefreshCw size={14} aria-hidden="true" />}
              {t("network.dns.refresh")}
            </Button>
          </>
        )}
        <div className="flex flex-wrap gap-2" aria-label={t("network.dns.jump")} role="group">
          <JumpChip target="dns-entries" label={t("network.dns.chips.entries")} count={counts?.entries ?? network.dns_hosts.length} />
          <JumpChip target="dns-forwards" label={t("network.dns.chips.forwards")} count={counts?.forwards} />
          <JumpChip target="dns-dot" label={t("network.dns.chips.dot")} count={counts?.dot} />
          <JumpChip target="dns-acls" label={t("network.dns.chips.acls")} count={counts?.acls} />
          <JumpChip target="dns-blocklists" label={t("network.dns.chips.blocklists")} count={counts?.blocklists} />
          <JumpChip target="dns-settings" label={t("network.dns.chips.settings")} />
          <JumpChip target="dns-core" label={t("network.dns.chips.core")} />
          <JumpChip target="dns-diagnose" label={t("network.dns.chips.diagnose")} />
        </div>
      </div>
      {notice && (
        <p role="status" className={`mb-4 text-sm ${notice.tone === "warning" ? "text-[rgb(var(--tone-warning-text))]" : "text-slate-600"}`} data-testid="dns-notice">
          {notice.text}
        </p>
      )}

      <HaSyncBanner hostId={hostId} hostName={network.host_name} areas={waiting} readOnly={readOnly} onDone={() => setWaitingKey((n) => n + 1)} />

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

      <Card id="dns-forwards" className="mb-4 scroll-mt-4 overflow-hidden">
        <NetworkObjectSection hostId={hostId} kind="dns_forward" title={t("network.kinds.dns_forward")} reloadKey={reloadKey} readOnly={readOnly} onChange={onChange} />
      </Card>
      <Card id="dns-dot" className="mb-4 scroll-mt-4 overflow-hidden">
        <NetworkObjectSection hostId={hostId} kind="dns_dot" title={t("network.kinds.dns_dot")} reloadKey={reloadKey} readOnly={readOnly} onChange={onChange} />
      </Card>

      {loadError === "forbidden" && (
        <Card className="mb-4 overflow-hidden"><Note tone="warning" testId="dns-forbidden">{t("network.dns.forbidden")}</Note></Card>
      )}
      {loadError === "failed" && (
        <Card className="mb-4 overflow-hidden"><Note tone="warning" testId="dns-failed">{t("network.dns.loadFailed")}</Note></Card>
      )}
      {!dns && !loadError && <Skeleton className="mb-4 h-40 w-full" />}
      {noData && (
        <Card className="mb-4 overflow-hidden">
          <Note tone="warning" testId="dns-never-read">{t("network.dns.neverReadReason", { reason: readErrorText(t, dns!.error) || t("network.dns.readError.unknown") })}</Note>
        </Card>
      )}
      {dns && !noData && (
        <>
          <AclCard dns={dns} />
          <BlocklistCard dns={dns} />
          <DnsBlocklists {...slot} />
          <SettingsCard dns={dns} />
        </>
      )}
      <DnsCoreUsage hostId={hostId} reloadKey={reloadKey} />
      <DnsWritePanels {...slot} />
      <DnsCsv {...slot} />
      <DnsLiveDiag {...slot} />
      <DnsDiagnose hostId={hostId} dns={dns} />
      <DnsUsageHistory hostId={hostId} reloadKey={reloadKey} />
    </div>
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
