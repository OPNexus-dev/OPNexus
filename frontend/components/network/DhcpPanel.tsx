"use client";

// The sub-pages of Netzwerk › DHCP (dnsmasq hosts and ranges, Kea subnets and reservations, ...). Moved from app/network/[tab]/page.tsx in 1.44 (WP-00); split into
// sub-pages in 1.47 (A-16 part 2). Every card belongs to exactly one sub-page (lib/networkSubpages.ts, DHCP_CARD_SUBPAGE; networkSubpagesCards.test.tsx pins
// "every card once, at most six per page"). What all sub-pages share (the bar "Active DHCP service", the overview, the jump of a check) is in DhcpFrame.tsx.
//   - Overview (default):  the checks (WP-16), "Move from ISC" (only with ISC), the pool usage, the leases (WP-14, only with hosts.leases).
//   - Assignments:         the dnsmasq hosts and ranges, the Kea subnets and reservations, the ISC configuration (read only), the CSV.
//   - Service:             the Kea settings, the options (P2-14), the relay, the Control Agent, the DDNS agent, the other services (read only).
//   - High availability:   the Kea HA card and the list of the HA peers.
// WP-11: the sections of a switched-off service are marked, not hidden. WP-18: a dynamic lease can be taken over as a reservation.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Column, DataTable } from "@/components/ui/DataTable";
import { MenuAction } from "@/components/ui/ActionMenu";
import { Skeleton } from "@/components/ui/Skeleton";
import { HostNetwork } from "@/lib/api";
import { DhcpServiceName } from "@/lib/dhcp";
import { currentSubPage } from "@/lib/networkSubpages";
import { addressSortValue, macSortValue } from "@/lib/sortKeys";
import { Globe } from "lucide-react";
import { ReactNode } from "react";
import { DhcpChecksCard } from "./DhcpChecks";
import { DhcpCsv } from "./DhcpCsv";
import { useDhcpFrame } from "./DhcpFrame";
import { DhcpKeaHa } from "./DhcpKeaHa";
import { DhcpKeaPeers } from "./DhcpKeaPeers";
import { IscSection, LeasesCard } from "./DhcpLeases";
import { DhcpMigrationCard } from "./DhcpMigrationCard";
import { DhcpMoreServices } from "./DhcpMoreServices";
import { DhcpKeaSettings } from "./DhcpKeaSettings";
import { DhcpKeaCtrlAgent } from "./DhcpKeaCtrlAgent";
import { DhcpKeaDdns } from "./DhcpKeaDdns";
import { DhcpOptions } from "./DhcpOptions";
import { DhcpPoolUsage } from "./DhcpPoolUsage";
import { DhcpRelay } from "./DhcpRelay";
import { Empty, SubHeader, dash, objectActions } from "./shared";

/** One sub-page: a named section (no heading with the tab's name: the page already has its h1 and the strip) with its cards one under the other. */
function Page({ slug, children }: { slug: string; children: ReactNode }) {
  const { t } = useLanguage();
  const page = currentSubPage("dhcp", slug);
  return <section aria-label={page ? t(page.labelKey) : undefined} data-testid={`dhcp-page-${slug || "overview"}`}>{children}</section>;
}

/** The sub-page of the path segment (undefined = the default, Overview). An unknown slug shows nothing: the layout sends the browser to the right address. */
export function DhcpPanel({ sub }: { sub?: string }) {
  switch (sub ?? "") {
    case "": return <OverviewPage />;
    case "assignments": return <AssignmentsPage />;
    case "service": return <ServicePage />;
    case "ha": return <HaPage />;
    default: return null;
  }
}

function OverviewPage() {
  const { network, onChange, readOnly, services, jump } = useDhcpFrame();
  const slot = { network, onChange, readOnly, services };
  return (
    <Page slug="">
      <DhcpChecksCard hostId={network.host_id} reloadToken={network} onJump={jump} />
      {/* Mount points of 1.44 Phase 2 (P2-00) */}
      <DhcpMigrationCard {...slot} />
      <DhcpPoolUsage {...slot} />
      <LeasesCard hostId={network.host_id} hostName={network.host_name} network={network} onChange={onChange} readOnly={readOnly} />
    </Page>
  );
}

function AssignmentsPage() {
  const { t } = useLanguage();
  const { network, onChange, readOnly, overview, services, markRow } = useDhcpFrame();
  const slot = { network, onChange, readOnly, services };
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
    { key: "host", header: t("network.field.host"), priority: "primary", isTitle: true, cell: (h) => `${h.host}${h.domain ? `.${h.domain}` : ""}`, sortable: true, sortValue: (h) => `${h.host}${h.domain ? `.${h.domain}` : ""}` || null },
    { key: "ip", header: t("network.field.ip"), priority: "primary", mono: true, cell: (h) => h.ip || dash, sortable: true, sortValue: (h) => addressSortValue(h.ip.split(",")[0]) },
    { key: "hwaddr", header: t("network.field.hwaddr"), priority: "high", mono: true, cell: (h) => h.hwaddr || dash, sortable: true, sortValue: (h) => macSortValue(h.hwaddr) },
    { key: "description", header: t("common.description"), priority: "medium", cell: (h) => h.description || dash },
  ];
  const rangeColumns: Column<Range>[] = [
    { key: "range", header: `${t("network.field.start_addr")} – ${t("network.field.end_addr")}`, priority: "primary", isTitle: true, mono: true, cell: (r) => `${r.start_addr} – ${r.end_addr}`, sortable: true, sortValue: (r) => addressSortValue(r.start_addr) },
    { key: "interface", header: t("network.field.interface"), priority: "primary", mono: true, cell: (r) => r.interface || dash, sortable: true, sortValue: (r) => r.interface || null },
    { key: "lease_time", header: t("network.field.lease_time"), priority: "high", mono: true, cell: (r) => r.lease_time || dash },
    { key: "domain", header: t("network.field.domain"), priority: "medium", cell: (r) => r.domain || dash },
    { key: "ra_mode", header: t("network.field.ra_mode"), priority: "medium", mono: true, cell: (r) => r.ra_mode || dash },
    { key: "nosync", header: t("network.field.nosync"), priority: "medium", cell: (r) => (r.nosync ? <Badge tone="info">{t("network.field.nosync")}</Badge> : dash) },
    { key: "description", header: t("common.description"), priority: "medium", cell: (r) => r.description || dash },
  ];
  const subnetColumns: Column<Subnet>[] = [
    { key: "subnet", header: t("network.field.subnet"), priority: "primary", isTitle: true, mono: true, cell: (s) => s.subnet, sortable: true, sortValue: (s) => addressSortValue(s.subnet) },
    { key: "pools", header: t("network.field.pools"), priority: "high", mono: true, cell: (s) => s.pools || dash },
    { key: "routers", header: t("network.field.option_data.routers"), priority: "high", mono: true, cell: (s) => s.routers || dash },
    { key: "description", header: t("common.description"), priority: "medium", cell: (s) => s.description || dash },
  ];
  const reservationColumns: Column<Reservation>[] = [
    { key: "ip", header: t("network.field.ip_address"), priority: "primary", isTitle: true, mono: true, cell: (r) => r.ip_address, sortable: true, sortValue: (r) => addressSortValue(r.ip_address) },
    { key: "hw", header: t("network.field.hw_address"), priority: "high", mono: true, cell: (r) => r.hw_address || dash, sortable: true, sortValue: (r) => macSortValue(r.hw_address) },
    { key: "hostname", header: t("network.field.hostname"), priority: "high", cell: (r) => r.hostname || dash, sortable: true, sortValue: (r) => r.hostname || null },
    { key: "subnet", header: t("network.field.subnet"), priority: "medium", mono: true, cell: (r) => r.subnet, sortable: true, sortValue: (r) => addressSortValue(r.subnet) },
  ];
  const sectionOff = (name: DhcpServiceName) =>
    off(name) && (
      <p className="border-b border-[rgb(var(--tone-warning-border))] bg-[rgb(var(--tone-warning-bg))] px-5 py-2 text-xs text-[rgb(var(--tone-warning-text))]" data-testid={`dhcp-off-${name}`}>
        {t("network.dhcp.serviceOff")}
      </p>
    );
  return (
    <Page slug="assignments">
      <section data-testid="dhcp-dnsmasq-hosts">
        <SubHeader title={t("network.dhcp.dnsmasq")} kind="dhcp_host" onChange={onChange} readOnly={readOnly} />
        {sectionOff("dnsmasq")}
        {network.dhcp_hosts.length === 0 ? <Empty text={t("network.empty")} /> : <DataTable bare label={t("network.dhcp.dnsmasq")} rows={network.dhcp_hosts} rowKey={(h) => h.uuid} rowClassName={markRow} columns={hostColumns} actions={(h) => hostEdit(h.uuid)} />}
      </section>
      <section data-testid="dhcp-dnsmasq-ranges">
        <SubHeader title={t("network.dhcp.dnsmasqRanges")} kind="dhcp_range" onChange={onChange} readOnly={readOnly} />
        {sectionOff("dnsmasq")}
        {network.dhcp_ranges.length === 0 ? <Empty text={t("network.empty")} /> : <DataTable bare label={t("network.dhcp.dnsmasqRanges")} rows={network.dhcp_ranges} rowKey={(r) => r.uuid} rowClassName={markRow} columns={rangeColumns} actions={(r) => rangeEdit(r.uuid)} />}
      </section>
      <section data-testid="dhcp-kea-subnets">
        <SubHeader title={t("network.dhcp.keaSubnets")} kind="kea_subnet" onChange={onChange} readOnly={readOnly} />
        {sectionOff("kea")}
        {network.kea_subnets.length === 0 ? <Empty text={t("network.empty")} /> : <DataTable bare label={t("network.dhcp.keaSubnets")} rows={network.kea_subnets} rowKey={(s) => s.uuid} rowClassName={markRow} columns={subnetColumns} actions={(s) => subnetEdit(s.uuid)} />}
      </section>
      <section data-testid="dhcp-kea-reservations">
        <SubHeader title={t("network.dhcp.keaReservations")} kind="kea_reservation" onChange={onChange} readOnly={readOnly} />
        {sectionOff("kea")}
        {network.kea_reservations.length === 0 ? <Empty text={t("network.empty")} /> : <DataTable bare label={t("network.dhcp.keaReservations")} rows={network.kea_reservations} rowKey={(r) => r.uuid} rowClassName={markRow} columns={reservationColumns} actions={(r) => reservationEdit(r.uuid)} />}
      </section>
      <IscSection isc={overview?.isc} status={overview?.isc_status} />
      <DhcpCsv {...slot} />
    </Page>
  );
}

function ServicePage() {
  const { network, onChange, readOnly, reloadKey, services } = useDhcpFrame();
  const slot = { network, onChange, readOnly, services };
  return (
    <Page slug="service">
      <DhcpKeaSettings {...slot} reloadKey={reloadKey} />
      <DhcpOptions {...slot} reloadKey={reloadKey} />
      <DhcpRelay {...slot} reloadKey={reloadKey} />
      <DhcpKeaCtrlAgent {...slot} reloadKey={reloadKey} />
      <DhcpKeaDdns {...slot} reloadKey={reloadKey} />
      <DhcpMoreServices {...slot} reloadKey={reloadKey} />
    </Page>
  );
}

function HaPage() {
  const { t } = useLanguage();
  const { network, onChange, readOnly, reloadKey, services, failed } = useDhcpFrame();
  const slot = { network, onChange, readOnly, services };
  // High availability exists only with Kea; without it this page says so instead of staying empty (and asks nothing of the firewall).
  if (!services) return <Page slug="ha">{failed ? <Empty text={t("network.dhcp.detectFailed")} /> : <Skeleton className="h-24 w-full" />}</Page>;
  if (services.kea.installed !== true) return <Page slug="ha"><Empty text={t(services.kea.installed === false ? "network.dhcp.keaHa.noKea" : "network.dhcp.keaHa.keaUnknown")} /></Page>;
  return (
    <Page slug="ha">
      <DhcpKeaHa {...slot} />
      <DhcpKeaPeers {...slot} reloadKey={reloadKey} />
    </Page>
  );
}
