"use client";

// DHCP panel of Netzwerk › DHCP (dnsmasq hosts and ranges, Kea subnets and reservations). Moved from app/network/[tab]/page.tsx in 1.44
// (WP-00); the DHCP strand (WP-11, 14, 16, 18) extends this file, nobody else touches the page.
// WP-11: a bar names the DHCP service that really hands out addresses; the sections of a switched-off service are marked, not hidden.
// WP-14: the lease table (only with the permission hosts.leases) and the ISC section (read only) sit in DhcpLeases.tsx.
// WP-16: the card "Checks" (DhcpChecks.tsx) on top; "Show" scrolls to the row of the object and marks it for a moment.
// WP-18: a dynamic lease can be taken over as a reservation (the lease card opens the normal change dialog with the lease's values).
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Column, DataTable } from "@/components/ui/DataTable";
import { MenuAction } from "@/components/ui/ActionMenu";
import { api, HostNetwork } from "@/lib/api";
import { CheckRef, DHCP_SERVICES, DhcpOverview, DhcpServiceName, DhcpServices, refRowId } from "@/lib/dhcp";
import { Globe } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { DhcpChecksCard } from "./DhcpChecks";
import { DhcpCsv } from "./DhcpCsv";
import { DhcpKeaHa } from "./DhcpKeaHa";
import { IscSection, LeasesCard } from "./DhcpLeases";
import { DhcpMigrationCard } from "./DhcpMigrationCard";
import { DhcpMoreServices } from "./DhcpMoreServices";
import { DhcpKeaSettings } from "./DhcpKeaSettings";
import { DhcpKeaCtrlAgent } from "./DhcpKeaCtrlAgent";
import { DhcpKeaDdns } from "./DhcpKeaDdns";
import { DhcpOptions } from "./DhcpOptions";
import { DhcpPoolUsage } from "./DhcpPoolUsage";
import { DhcpRelay } from "./DhcpRelay";
import { Empty, SubHeader, TableProps, dash, objectActions } from "./shared";

/** The bar "Active DHCP service: ..." with one chip per active service (or the reason there is none). */
function ServiceBar({ services, failed }: { services: DhcpServices | null; failed: boolean }) {
  const { t } = useLanguage();
  const active = services ? DHCP_SERVICES.filter((n) => services[n].enabled === true) : [];
  return (
    <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 px-5 py-3 text-sm" data-testid="dhcp-service-bar">
      <span className="font-semibold text-slate-700">{t("network.dhcp.active")}</span>
      {!services ? (
        <span className="text-slate-500">{failed ? t("network.dhcp.detectFailed") : t("common.loading")}</span>
      ) : active.length > 0 ? (
        active.map((n) => (
          <Badge key={n} tone="success">
            {t(`network.dhcp.service.${n}`)}
          </Badge>
        ))
      ) : (
        <span className="text-slate-600">{t(services.backend === "unknown" ? "network.dhcp.backendUnknown" : "network.dhcp.backendNone")}</span>
      )}
      {services && services.unavailable.length > 0 && (
        <Badge tone="warning" title={services.unavailable.join(", ")}>
          {t("network.dhcp.partlyUnreadable")}
        </Badge>
      )}
    </div>
  );
}

export function DhcpPanel({ network, onChange, readOnly, reloadKey = 0 }: TableProps & { reloadKey?: number }) {
  const { t } = useLanguage();
  const [overview, setOverview] = useState<DhcpOverview | null>(null);
  const [failed, setFailed] = useState(false);
  // WP-16: the row a check points at ("Show"), marked until the next one or for 4 seconds.
  const [marked, setMarked] = useState<string | null>(null);
  const root = useRef<HTMLDivElement>(null);
  const services: DhcpServices | null = overview?.services ?? null;
  useEffect(() => {
    let cancelled = false;
    setOverview(null);
    setFailed(false);
    api
      .getDhcpOverview(network.host_id)
      .then((o) => !cancelled && setOverview(o))
      .catch(() => !cancelled && setFailed(true));
    return () => {
      cancelled = true;
    };
  }, [network.host_id]);
  const jump = (ref: CheckRef) => {
    const id = refRowId(ref);
    const target = id
      ? Array.from(root.current?.querySelectorAll<HTMLElement>("[data-row-id]") ?? []).find((el) => el.dataset.rowId === id)
      : root.current?.querySelector<HTMLElement>('[data-testid="dhcp-isc"]');
    setMarked(id);
    target?.scrollIntoView?.({ block: "center", behavior: "smooth" });
    if (id) window.setTimeout(() => setMarked((m) => (m === id ? null : m)), 4000);
  };
  const markRow = (row: { uuid: string }) => (marked === row.uuid ? "bg-[rgb(var(--tone-warning-bg))]" : undefined);
  // Marked only when the service is known to be off (enabled === false); an unreadable one (null) gets no verdict.
  const off = (name: DhcpServiceName) => services?.[name].enabled === false;
  const hostEdit = objectActions("dhcp_host", onChange, readOnly, t);
  const rangeEdit = objectActions("dhcp_range", onChange, readOnly, t);
  const subnetBase = objectActions("kea_subnet", onChange, readOnly, t);
  // 1.46 V2a: the DDNS fields of a subnet have a kind of their own (the TSIG secret must stay out of the normal subnet form): a row action next to Edit
  const subnetEdit = (uuid: string): MenuAction[] => {
    const [edit, ...rest] = subnetBase(uuid);
    return [edit, { key: "ddns", label: t("network.dhcp.ddnsRow"), icon: Globe, onSelect: () => onChange({ kind: "kea_subnet_ddns", action: "set", uuid }), disabled: readOnly }, ...rest];
  };
  const reservationEdit = objectActions("kea_reservation", onChange, readOnly, t);
  type Host = HostNetwork["dhcp_hosts"][number];
  type Range = HostNetwork["dhcp_ranges"][number];
  type Subnet = HostNetwork["kea_subnets"][number];
  type Reservation = HostNetwork["kea_reservations"][number];
  const hostColumns: Column<Host>[] = [
    { key: "host", header: t("network.field.host"), priority: "primary", isTitle: true, cell: (h) => `${h.host}${h.domain ? `.${h.domain}` : ""}` },
    { key: "ip", header: t("network.field.ip"), priority: "primary", mono: true, cell: (h) => h.ip || dash },
    { key: "hwaddr", header: t("network.field.hwaddr"), priority: "high", mono: true, cell: (h) => h.hwaddr || dash },
    { key: "description", header: t("common.description"), priority: "medium", cell: (h) => h.description || dash },
  ];
  const rangeColumns: Column<Range>[] = [
    { key: "range", header: `${t("network.field.start_addr")} – ${t("network.field.end_addr")}`, priority: "primary", isTitle: true, mono: true, cell: (r) => `${r.start_addr} – ${r.end_addr}` },
    { key: "interface", header: t("network.field.interface"), priority: "primary", mono: true, cell: (r) => r.interface || dash },
    { key: "lease_time", header: t("network.field.lease_time"), priority: "high", mono: true, cell: (r) => r.lease_time || dash },
    { key: "domain", header: t("network.field.domain"), priority: "medium", cell: (r) => r.domain || dash },
    { key: "ra_mode", header: t("network.field.ra_mode"), priority: "medium", mono: true, cell: (r) => r.ra_mode || dash },
    { key: "nosync", header: t("network.field.nosync"), priority: "medium", cell: (r) => (r.nosync ? <Badge tone="info">{t("network.field.nosync")}</Badge> : dash) },
    { key: "description", header: t("common.description"), priority: "medium", cell: (r) => r.description || dash },
  ];
  const subnetColumns: Column<Subnet>[] = [
    { key: "subnet", header: t("network.field.subnet"), priority: "primary", isTitle: true, mono: true, cell: (s) => s.subnet },
    { key: "pools", header: t("network.field.pools"), priority: "high", mono: true, cell: (s) => s.pools || dash },
    { key: "routers", header: t("network.field.option_data.routers"), priority: "high", mono: true, cell: (s) => s.routers || dash },
    { key: "description", header: t("common.description"), priority: "medium", cell: (s) => s.description || dash },
  ];
  const reservationColumns: Column<Reservation>[] = [
    { key: "ip", header: t("network.field.ip_address"), priority: "primary", isTitle: true, mono: true, cell: (r) => r.ip_address },
    { key: "hw", header: t("network.field.hw_address"), priority: "high", mono: true, cell: (r) => r.hw_address || dash },
    { key: "hostname", header: t("network.field.hostname"), priority: "high", cell: (r) => r.hostname || dash },
    { key: "subnet", header: t("network.field.subnet"), priority: "medium", mono: true, cell: (r) => r.subnet },
  ];
  const sectionOff = (name: DhcpServiceName) =>
    off(name) && (
      <p className="border-b border-[rgb(var(--tone-warning-border))] bg-[rgb(var(--tone-warning-bg))] px-5 py-2 text-xs text-[rgb(var(--tone-warning-text))]" data-testid={`dhcp-off-${name}`}>
        {t("network.dhcp.serviceOff")}
      </p>
    );
  const slot = { network, onChange, readOnly, services };
  return (
    <div ref={root}>
      <ServiceBar services={services} failed={failed} />
      <DhcpChecksCard hostId={network.host_id} reloadToken={network} onJump={jump} />
      {/* Mount points of 1.44 Phase 2 (P2-00): empty until their package; each package changes its own file only. */}
      <DhcpMigrationCard {...slot} />
      <DhcpPoolUsage {...slot} />
      <LeasesCard hostId={network.host_id} hostName={network.host_name} network={network} onChange={onChange} readOnly={readOnly} />
      <SubHeader title={t("network.dhcp.dnsmasq")} kind="dhcp_host" onChange={onChange} readOnly={readOnly} />
      {sectionOff("dnsmasq")}
      {network.dhcp_hosts.length === 0 ? <Empty text={t("network.empty")} /> : <DataTable bare label={t("network.dhcp.dnsmasq")} rows={network.dhcp_hosts} rowKey={(h) => h.uuid} rowClassName={markRow} columns={hostColumns} actions={(h) => hostEdit(h.uuid)} />}
      <SubHeader title={t("network.dhcp.dnsmasqRanges")} kind="dhcp_range" onChange={onChange} readOnly={readOnly} />
      {sectionOff("dnsmasq")}
      {network.dhcp_ranges.length === 0 ? <Empty text={t("network.empty")} /> : <DataTable bare label={t("network.dhcp.dnsmasqRanges")} rows={network.dhcp_ranges} rowKey={(r) => r.uuid} rowClassName={markRow} columns={rangeColumns} actions={(r) => rangeEdit(r.uuid)} />}
      <SubHeader title={t("network.dhcp.keaSubnets")} kind="kea_subnet" onChange={onChange} readOnly={readOnly} />
      {sectionOff("kea")}
      {network.kea_subnets.length === 0 ? <Empty text={t("network.empty")} /> : <DataTable bare label={t("network.dhcp.keaSubnets")} rows={network.kea_subnets} rowKey={(s) => s.uuid} rowClassName={markRow} columns={subnetColumns} actions={(s) => subnetEdit(s.uuid)} />}
      <SubHeader title={t("network.dhcp.keaReservations")} kind="kea_reservation" onChange={onChange} readOnly={readOnly} />
      {sectionOff("kea")}
      {network.kea_reservations.length === 0 ? <Empty text={t("network.empty")} /> : <DataTable bare label={t("network.dhcp.keaReservations")} rows={network.kea_reservations} rowKey={(r) => r.uuid} rowClassName={markRow} columns={reservationColumns} actions={(r) => reservationEdit(r.uuid)} />}
      <DhcpOptions {...slot} reloadKey={reloadKey} />
      <DhcpKeaSettings {...slot} reloadKey={reloadKey} />
      <DhcpRelay {...slot} reloadKey={reloadKey} />
      <DhcpKeaCtrlAgent {...slot} reloadKey={reloadKey} />
      <DhcpKeaDdns {...slot} reloadKey={reloadKey} />
      <DhcpKeaHa {...slot} />
      <DhcpCsv {...slot} />
      <DhcpMoreServices {...slot} />
      <IscSection isc={overview?.isc} status={overview?.isc_status} />
    </div>
  );
}
