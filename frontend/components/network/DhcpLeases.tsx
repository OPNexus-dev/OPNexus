"use client";

// WP-14 (1.44): the lease table and the ISC section of Netzwerk › DHCP.
// Leases are personal data (MAC addresses, device names). This file keeps them in component state only: no storage, no URL, no
// logging; the filter runs here, so no name is ever sent to the server. The card is neither shown nor requested without `hosts.leases`.
// WP-18: "Take over as reservation" turns a dynamic lease into the start values of the normal change dialog (it writes nothing by itself).
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { MenuAction } from "@/components/ui/ActionMenu";
import { Button } from "@/components/ui/Button";
import { Column, DataTable } from "@/components/ui/DataTable";
import { FilterBar } from "@/components/ui/FilterBar";
import { Tooltip } from "@/components/ui/Tooltip";
import { api, HostNetwork } from "@/lib/api";
import { IscConfig, IscInterface, IscStaticMap, LeaseFilter, LeaseList, NO_LEASE_FILTER, NetLease, filterLeases, leaseToPreset } from "@/lib/dhcp";
import { addressSortValue, macSortValue } from "@/lib/sortKeys";
import { useHolds } from "@/lib/usePermissions";
import { Plus, RefreshCw, Trash2 } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { KeaLeaseForget } from "./KeaLeaseForget";
import { Empty, OpenChange, dash } from "./shared";

/**
 * The card "Leases": nothing at all without the permission `hosts.leases` (not rendered, not requested).
 * With `onChange` and a `network`, a dynamic lease of dnsmasq or Kea gets the row action "Take over as reservation" (not for a read-only account).
 * With `hostName`, a Kea lease also gets "Forget" (1.46 K6; needs `hosts.operate`, never on a read-only page): a dialog that deletes the one lease on the firewall.
 */
export function LeasesCard({ hostId, hostName, network, onChange, readOnly = true }: { hostId: string; hostName?: string; network?: Pick<HostNetwork, "kea_subnets">; onChange?: OpenChange; readOnly?: boolean }) {
  const { t, errorMessage, locale } = useLanguage();
  const allowed = useHolds("hosts.leases");
  const mayOperate = useHolds("hosts.operate");
  const [forgetting, setForgetting] = useState<string | null>(null);   // the address of the lease whose dialog is open (nothing else of a lease is kept)
  const [data, setData] = useState<LeaseList | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [filter, setFilter] = useState<LeaseFilter>(NO_LEASE_FILTER);

  const load = useCallback(() => {
    setLoading(true);
    setError(null);
    return api
      .getDhcpLeases(hostId)
      .then((list) => setData(list))
      .catch((e) => setError(errorMessage(e, "network.dhcp.leases.loadFailed")))
      .finally(() => setLoading(false));
  }, [hostId, errorMessage]);

  useEffect(() => {
    if (!allowed) return;
    let cancelled = false;
    setData(null);
    setFilter(NO_LEASE_FILTER);
    setLoading(true);
    setError(null);
    api
      .getDhcpLeases(hostId)
      .then((list) => !cancelled && setData(list))
      .catch((e) => !cancelled && setError(errorMessage(e, "network.dhcp.leases.loadFailed")))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
      setData(null);   // a lease table does not outlive the view
    };
    // errorMessage changes with the language only; a language switch must not read the firewall again
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hostId, allowed]);

  const rows = useMemo(() => (data ? filterLeases(data.rows, filter) : []), [data, filter]);
  if (!allowed) return null;

  const interfaces = Array.from(new Set((data?.rows ?? []).map((r) => r.interface).filter(Boolean))).sort();
  const when = (iso: string | null) => (iso ? new Date(iso).toLocaleString(locale) : null);
  const columns: Column<NetLease>[] = [
    { key: "address", header: t("network.dhcp.leases.col.address"), priority: "primary", isTitle: true, mono: true, cell: (r) => r.address, sortable: true, sortValue: (r) => addressSortValue(r.address) },
    { key: "hostname", header: t("network.dhcp.leases.col.hostname"), priority: "primary", cell: (r) => r.hostname || dash, sortable: true, sortValue: (r) => r.hostname || null },
    { key: "mac", header: t("network.dhcp.leases.col.mac"), priority: "high", mono: true, cell: (r) => r.mac || dash, sortable: true, sortValue: (r) => macSortValue(r.mac) },
    { key: "interface", header: t("network.dhcp.leases.col.interface"), priority: "high", cell: (r) => r.interface || dash, sortable: true, sortValue: (r) => r.interface },
    {
      key: "kind", header: t("network.dhcp.leases.col.kind"), priority: "high",
      cell: (r) => (
        <span className="inline-flex flex-wrap items-center gap-1">
          <Badge tone={r.kind === "static" ? "info" : "neutral"}>{t(`network.dhcp.leases.kind.${r.kind}`)}</Badge>
          <Badge tone="neutral">{t(`network.dhcp.service.${r.backend}Short`)}</Badge>
          {r.online !== null && <Badge tone={r.online ? "success" : "neutral"}>{t(r.online ? "network.dhcp.leases.online" : "network.dhcp.leases.offline")}</Badge>}
        </span>
      ),
    },
    {
      key: "expires", header: t("network.dhcp.leases.col.expires"), priority: "medium", sortable: true, sortValue: (r) => r.expires_at,
      cell: (r) => (r.expires_at ? (new Date(r.expires_at).getTime() < Date.now() ? <Badge tone="warning">{t("network.dhcp.leases.expired")} {when(r.expires_at)}</Badge> : when(r.expires_at)) : t("network.dhcp.leases.noExpiry")),
    },
    { key: "vendor", header: t("network.dhcp.leases.col.vendor"), priority: "low", cell: (r) => r.vendor || dash },
  ];

  const adopt = onChange && network && !readOnly
    ? (lease: NetLease): MenuAction[] => {
        const taken = lease.kind === "dynamic" ? leaseToPreset(lease, network) : null;
        return taken ? [{ key: "adopt", label: t("network.dhcp.leases.adopt"), icon: Plus, onSelect: () => onChange({ kind: taken.kind, action: "add", preset: taken.preset }) }] : [];
      }
    : undefined;
  const forget = hostName && mayOperate && !readOnly
    ? (lease: NetLease): MenuAction[] => (lease.backend === "kea" ? [{ key: "forget", label: t("network.dhcp.leases.forget"), icon: Trash2, tone: "danger", onSelect: () => setForgetting(lease.address) }] : [])
    : undefined;
  const rowActions = adopt || forget ? (lease: NetLease): MenuAction[] => [...(adopt?.(lease) ?? []), ...(forget?.(lease) ?? [])] : undefined;
  const stats = data?.stats ?? {};
  return (
    <section data-testid="dhcp-leases">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3">
        <h2 className="text-sm font-semibold text-slate-700">
          <Tooltip content={t("network.dhcp.leases.privacy")}>
            <span>{t("network.dhcp.leases.title")}</span>
          </Tooltip>
        </h2>
        <Button variant="outline" onClick={() => void load()} disabled={loading}>
          <RefreshCw size={16} className={loading ? "animate-spin" : undefined} />
          {t("common.refresh")}
        </Button>
      </div>
      {error && <p role="alert" className="border-b border-slate-200 px-5 py-2 text-sm text-slate-700" data-testid="dhcp-leases-error">{error}</p>}
      {data && (
        <>
          <div className="px-5 py-3">
            <FilterBar
              search={{ value: filter.text, onChange: (text) => setFilter({ ...filter, text }), placeholder: t("network.dhcp.leases.search"), label: t("network.dhcp.leases.search") }}
              filters={[
                { key: "interface", label: t("network.dhcp.leases.col.interface"), value: filter.interface, onChange: (v) => setFilter({ ...filter, interface: v }),
                  options: interfaces.map((i) => ({ value: i, label: i })), allLabel: t("network.dhcp.leases.allInterfaces") },
                { key: "kind", label: t("network.dhcp.leases.col.kind"), value: filter.kind, onChange: (v) => setFilter({ ...filter, kind: v }),
                  options: [{ value: "dynamic", label: t("network.dhcp.leases.kind.dynamic") }, { value: "static", label: t("network.dhcp.leases.kind.static") }], allLabel: t("network.dhcp.leases.allKinds") },
              ]}
              onReset={() => setFilter(NO_LEASE_FILTER)}
              trailing={<span className="text-sm text-slate-500">{t("network.dhcp.leases.count", { shown: rows.length, total: data.rows.length })}</span>}
            />
          </div>
          {data.unavailable.length > 0 && (
            <p className="px-5 pb-2 text-xs text-[rgb(var(--tone-warning-text))]" data-testid="dhcp-leases-unavailable">
              {t("network.dhcp.leases.unavailable", { services: data.unavailable.map((s) => t(`network.dhcp.service.${s}Short`)).join(", ") })}
            </p>
          )}
          {stats.truncated === 1 && (
            <p className="px-5 pb-2 text-xs text-[rgb(var(--tone-warning-text))]" data-testid="dhcp-leases-truncated">{t("network.dhcp.leases.truncated", { limit: data.rows.length })}</p>
          )}
          {(stats.skipped ?? 0) > 0 && <p className="px-5 pb-2 text-xs text-slate-500">{t("network.dhcp.leases.skipped", { count: stats.skipped })}</p>}
          {data.rows.length === 0 ? (
            <Empty text={t("network.dhcp.leases.empty")} />
          ) : (
            <DataTable bare label={t("network.dhcp.leases.title")} rows={rows} rowKey={(r) => `${r.backend}|${r.interface}|${r.address}|${r.mac}`} columns={columns} actions={rowActions} empty={<Empty text={t("network.dhcp.leases.noMatch")} />} />
          )}
        </>
      )}
      {!data && !error && <Empty text={t("common.loading")} />}
      {forgetting && hostName && <KeaLeaseForget hostId={hostId} hostName={hostName} address={forgetting} onClose={() => setForgetting(null)} onDone={() => void load()} />}
    </section>
  );
}

/** The ISC DHCP section: ranges and static assignments from the config.xml, read only. Shown only when the ISC plugin is installed. */
export function IscSection({ isc, status }: { isc: IscConfig | null | undefined; status: string | undefined }) {
  const { t } = useLanguage();
  if (!status || status === "none") return null;
  const interfaces = isc?.interfaces ?? [];
  const interfaceColumns: Column<IscInterface>[] = [
    { key: "if", header: t("network.dhcp.isc.col.interface"), priority: "primary", isTitle: true, mono: true, cell: (i) => i.if_, sortable: true, sortValue: (i) => i.if_ },
    { key: "range", header: t("network.dhcp.isc.col.range"), priority: "primary", mono: true, cell: (i) => (i.range_from ? `${i.range_from} – ${i.range_to}` : dash), sortable: true, sortValue: (i) => addressSortValue(i.range_from) },
    { key: "enabled", header: t("network.dhcp.isc.col.state"), priority: "high", cell: (i) => <Badge tone={i.enabled ? "success" : "neutral"}>{t(i.enabled ? "common.statusOnline" : "common.statusDisabled")}</Badge> },
    { key: "lease", header: t("network.dhcp.isc.col.lease"), priority: "medium", mono: true, cell: (i) => (i.default_lease !== null || i.max_lease !== null ? `${i.default_lease ?? dash} / ${i.max_lease ?? dash}` : dash) },
    { key: "domain", header: t("network.dhcp.isc.col.domain"), priority: "medium", cell: (i) => i.domain || dash },
    { key: "gateway", header: t("network.dhcp.isc.col.gateway"), priority: "medium", mono: true, cell: (i) => i.gateway || dash },
    { key: "dns", header: t("network.dhcp.isc.col.dns"), priority: "low", mono: true, cell: (i) => (i.dns_servers.length ? i.dns_servers.join(", ") : dash) },
  ];
  type Assignment = IscStaticMap & { if_: string };
  const assignments: Assignment[] = interfaces.flatMap((i) => i.staticmaps.map((m) => ({ ...m, if_: i.if_ })));
  const mapColumns: Column<Assignment>[] = [
    { key: "ip", header: t("network.dhcp.isc.col.ip"), priority: "primary", isTitle: true, mono: true, cell: (m) => m.ipaddr || dash, sortable: true, sortValue: (m) => addressSortValue(m.ipaddr) },
    { key: "hostname", header: t("network.dhcp.isc.col.hostname"), priority: "primary", cell: (m) => m.hostname || dash, sortable: true, sortValue: (m) => m.hostname || null },
    { key: "mac", header: t("network.dhcp.isc.col.mac"), priority: "high", mono: true, cell: (m) => m.mac || dash, sortable: true, sortValue: (m) => macSortValue(m.mac) },
    { key: "if", header: t("network.dhcp.isc.col.interface"), priority: "high", mono: true, cell: (m) => m.if_, sortable: true, sortValue: (m) => m.if_ },
    { key: "descr", header: t("common.description"), priority: "medium", cell: (m) => m.description || dash },
    { key: "dns", header: t("network.dhcp.isc.col.ownDns"), priority: "low", cell: (m) => (m.own_dns ? <Badge tone="info">{t("network.dhcp.isc.col.ownDns")}</Badge> : dash) },
  ];
  return (
    <section data-testid="dhcp-isc">
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 px-5 py-3">
        <h2 className="text-sm font-semibold text-slate-700">{t("network.dhcp.isc.title")}</h2>
        <Badge tone="info">{t("network.dhcp.isc.readOnly")}</Badge>
      </div>
      <p className="border-b border-slate-200 px-5 py-2 text-xs text-slate-500">{t("network.dhcp.isc.endOfLife")}</p>
      {status === "throttled" && <Empty text={t("network.dhcp.isc.throttled")} />}
      {status === "unavailable" && <Empty text={t("network.dhcp.isc.unavailable")} />}
      {status === "ok" && (
        <>
          {interfaces.length === 0 ? (
            <Empty text={t("network.dhcp.isc.none")} />
          ) : (
            <DataTable bare label={t("network.dhcp.isc.title")} rows={interfaces} rowKey={(i) => i.if_} columns={interfaceColumns} />
          )}
          <div className="border-t border-slate-200 px-5 py-3">
            <h3 className="text-sm font-semibold text-slate-700">{t("network.dhcp.isc.staticmaps")}</h3>
          </div>
          {isc?.staticmaps_hidden ? (
            <Empty text={t("network.dhcp.isc.hidden")} />
          ) : assignments.length === 0 ? (
            <Empty text={t("network.empty")} />
          ) : (
            <DataTable bare label={t("network.dhcp.isc.staticmaps")} rows={assignments} rowKey={(m) => `${m.if_}|${m.mac}|${m.ipaddr}`} columns={mapColumns} />
          )}
        </>
      )}
    </section>
  );
}
