"use client";

// The content of a page of Netzwerk (1.47, A-16: the frame, the firewall, the dialog and the redirects moved to layout.tsx next to this file).
// This file is the page at /network/<tab>: the tables of interfaces, VLANs, VIPs, gateways, routes and devices, the comparison, and the DEFAULT sub-page of
// DNS (Entries) and of DHCP (Overview). The other sub-pages of DNS and DHCP are app/network/[tab]/[sub]/page.tsx.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge, BadgeTone } from "@/components/ui/Badge";
import { Card } from "@/components/ui/Card";
import { Column, DataTable } from "@/components/ui/DataTable";
import { PageHeader } from "@/components/ui/PageHeader";
import { NetworkCompare } from "@/components/NetworkCompare";
import { NetworkObjectSection } from "@/components/NetworkObjectSection";
import { Button } from "@/components/ui/Button";
import { DhcpPanel } from "@/components/network/DhcpPanel";
import { DnsPanel } from "@/components/network/DnsPanel";
import { useReadyNetwork } from "@/components/network/NetworkContext";
import { Empty, TableProps, dash, objectActions } from "@/components/network/shared";
import { HostNetwork, NetworkKind } from "@/lib/api";
import { addressSortValue } from "@/lib/sortKeys";
import { useReadOnlyFor } from "@/lib/useReadOnly";
import { Plus } from "lucide-react";
import { useParams } from "next/navigation";
import { useState } from "react";

type Section = "interfaces" | "vlans" | "vips" | "gateways" | "routes" | "dns" | "dhcp" | "devices" | "compare";

// Extra generic object lists shown below the main table of a page (and the whole "devices" page).
const EXTRA_SECTIONS: Partial<Record<Section, { kind: NetworkKind; titleKey: string }[]>> = {
  gateways: [{ kind: "gateway_group", titleKey: "network.kinds.gateway_group" }],
  devices: [
    { kind: "lagg", titleKey: "network.kinds.lagg" },
    { kind: "bridge", titleKey: "network.kinds.bridge" },
    { kind: "loopback", titleKey: "network.kinds.loopback" },
    { kind: "gre", titleKey: "network.kinds.gre" },
    { kind: "gif", titleKey: "network.kinds.gif" },
    { kind: "vxlan", titleKey: "network.kinds.vxlan" },
  ],
};

const SECTION_KIND: Partial<Record<Section, NetworkKind>> = { interfaces: "interface", vlans: "vlan", vips: "vip", gateways: "gateway", routes: "route" };

function statusTone(status: string): BadgeTone {
  const s = status.toLowerCase();
  if (s === "up" || s === "online") return "success";
  if (s === "down" || s === "offline") return "danger";
  return "neutral";
}

const HIDE_UNASSIGNED_KEY = "opnexus-network-hide-unassigned";

/** A number column: the firewall delivers numbers as text; an empty one sorts last. */
const numberValue = (v: string | null) => (v === null || v === "" || Number.isNaN(Number(v)) ? null : Number(v));

export default function NetworkPage() {
  // The path picks the section (the sub-navigation of the menu links to /network/<section>).
  const { tab } = useParams<{ tab: string }>();
  const section: Section = (["interfaces", "vlans", "vips", "gateways", "routes", "dns", "dhcp", "devices", "compare"].includes(tab) ? tab : "interfaces") as Section;
  if (section === "compare") return <ComparePage />;
  if (section === "dns") return <DnsPanel />;
  if (section === "dhcp") return <DhcpPanel />;
  return <SectionPage section={section} />;
}

function ComparePage() {
  const { t } = useLanguage();
  const readOnly = useReadOnlyFor("hosts.prepare", "hosts.operate");
  return (
    <div>
      <PageHeader title={t("nav.items.network-compare")} />
      <NetworkCompare readOnly={readOnly} />
    </div>
  );
}

function SectionPage({ section }: { section: Section }) {
  const { t } = useLanguage();
  const { network, hostId, readOnly, reloadKey, onChange: setChange } = useReadyNetwork();
  return (
    <>
      {SECTION_KIND[section] && (section !== "interfaces" || network.can_configure_interfaces) && (
        <fieldset disabled={readOnly} className="contents">
          <div className="mb-3 flex justify-end">
            <Button variant="outline" onClick={() => setChange({ kind: SECTION_KIND[section]!, action: "add" })}>
              <Plus size={16} />
              {t("network.rowAdd")}
            </Button>
          </div>
        </fieldset>
      )}
      <Card className="overflow-hidden">
        {/* No fieldset around the tables: their read-only controls must keep working; write actions are disabled one by one. */}
        {section === "interfaces" && <InterfacesTable network={network} onChange={setChange} readOnly={readOnly} />}
        {section === "vlans" && <VlansTable network={network} onChange={setChange} readOnly={readOnly} />}
        {section === "vips" && <VipsTable network={network} onChange={setChange} readOnly={readOnly} />}
        {section === "gateways" && <GatewaysTable network={network} onChange={setChange} readOnly={readOnly} />}
        {section === "routes" && <RoutesTable network={network} onChange={setChange} readOnly={readOnly} />}
        {(EXTRA_SECTIONS[section] ?? []).map((extra) => (
          <NetworkObjectSection
            key={extra.kind}
            hostId={hostId}
            kind={extra.kind}
            title={t(extra.titleKey)}
            reloadKey={reloadKey}
            readOnly={readOnly}
            onChange={setChange}
          />
        ))}
      </Card>
    </>
  );
}

function InterfacesTable({ network, onChange, readOnly }: TableProps) {
  const { t } = useLanguage();
  type Row = HostNetwork["interfaces"][number];
  // Only rendered once the inventory has arrived, so never on the server: the stored choice can be read right away.
  const [hide, setHide] = useState(() => {
    try { return localStorage.getItem(HIDE_UNASSIGNED_KEY) === "1"; } catch { return false; }
  });
  if (network.interfaces.length === 0) return <Empty text={t("network.empty")} />;
  const edit = objectActions("interface", onChange, readOnly, t);
  // Unassigned = OPNsense gives the device no identifier (its overview calls it "Unassigned Interface"). A disabled but assigned interface keeps its
  // identifier and stays. `assigned` is not used here: it needs the assignment API, which older firewalls lack, and it does not list the loopback.
  // The interface OPNexus reaches the firewall on is never hidden, assigned or not.
  const unassigned = network.interfaces.filter((i) => !i.identifier && !i.is_management);
  const rows = hide ? network.interfaces.filter((i) => !unassigned.includes(i)) : network.interfaces;
  const toggle = (value: boolean) => {
    setHide(value);
    try { localStorage.setItem(HIDE_UNASSIGNED_KEY, value ? "1" : "0"); } catch { /* storage may be blocked */ }
  };
  const nameOf = (i: Row) => (i.identifier ? `${i.description || i.identifier} (${i.identifier})` : null);
  const columns: Column<Row>[] = [
    {
      key: "device", header: t("network.col.device"), priority: "primary", isTitle: true, mono: true, sortable: true, sortValue: (i) => i.device,
      cell: (i) => (<>{i.device}{i.is_management && <Badge tone="warning" className="ml-2">{t("network.management")}</Badge>}</>),
    },
    { key: "status", header: t("network.col.status"), priority: "primary", sortable: true, sortValue: (i) => i.status, cell: (i) => <Badge tone={statusTone(i.status)}>{i.status}</Badge> },
    { key: "name", header: t("network.col.name"), priority: "high", sortable: true, sortValue: nameOf, cell: (i) => nameOf(i) ?? <span className="text-slate-400">{t("network.unassigned")}</span> },
    {
      key: "addresses", header: t("network.col.addresses"), priority: "medium", mono: true, sortable: true,
      // By the first address that is not link-local (every interface has an fe80:: one, which says nothing).
      sortValue: (i) => addressSortValue((i.addresses.find((a) => !a.address.toLowerCase().startsWith("fe80:")) ?? i.addresses[0])?.address),
      cell: (i) => i.addresses.length === 0 ? dash : i.addresses.map((a) => (
        <div key={a.address + (a.vhid ?? "")}>
          {a.address}
          {a.vhid && <span className="ml-2 text-slate-500">CARP vhid {a.vhid}{a.carp_status ? ` · ${a.carp_status}` : ""}</span>}
        </div>
      )),
    },
    { key: "type", header: t("network.col.type"), priority: "medium", sortable: true, sortValue: (i) => [i.ipv4_type, i.ipv6_type].filter(Boolean).join(" / ") || null, cell: (i) => [i.ipv4_type, i.ipv6_type].filter(Boolean).join(" / ") || dash },
    { key: "vlan", header: t("network.col.vlan"), priority: "low", sortable: true, sortValue: (i) => numberValue(i.vlan_tag), cell: (i) => (i.vlan_tag ? `${i.vlan_tag} (${i.vlan_parent ?? "?"})` : dash) },
  ];
  return (
    <>
      {unassigned.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 border-b border-slate-200 px-4 py-2 text-sm text-slate-600">
          <label className="flex min-h-8 items-center gap-2 [@media(pointer:coarse)]:min-h-11">
            <input type="checkbox" className="h-4 w-4 shrink-0 [@media(pointer:coarse)]:h-5 [@media(pointer:coarse)]:w-5" checked={hide} onChange={(e) => toggle(e.target.checked)} />
            {t("network.hideUnassigned")}
          </label>
          <span role="status">{hide ? t("network.hiddenCount", { count: unassigned.length }) : ""}</span>
        </div>
      )}
      <DataTable
        bare label={t("nav.items.network-interfaces")} rows={rows} rowKey={(i) => i.device} columns={columns}
        empty={<Empty text={t("network.empty")} />}
        actions={network.can_configure_interfaces ? (i) => (i.assigned && i.identifier ? edit(i.identifier) : []) : undefined}
      />
    </>
  );
}

function VlansTable({ network, onChange, readOnly }: TableProps) {
  const { t } = useLanguage();
  type Row = HostNetwork["vlans"][number];
  if (network.vlans.length === 0) return <Empty text={t("network.empty")} />;
  const edit = objectActions("vlan", onChange, readOnly, t);
  const columns: Column<Row>[] = [
    { key: "device", header: t("network.col.device"), priority: "primary", isTitle: true, mono: true, sortable: true, sortValue: (v) => v.device, cell: (v) => v.device ?? dash },
    { key: "tag", header: t("network.col.tag"), priority: "primary", tabular: true, sortable: true, sortValue: (v) => numberValue(v.tag), cell: (v) => v.tag },
    { key: "parent", header: t("network.col.parent"), priority: "high", mono: true, sortable: true, sortValue: (v) => v.parent, cell: (v) => v.parent },
    { key: "pcp", header: t("network.col.pcp"), priority: "medium", sortable: true, sortValue: (v) => numberValue(v.pcp), cell: (v) => v.pcp ?? dash },
    { key: "description", header: t("common.description"), priority: "medium", sortable: true, sortValue: (v) => v.description || null, cell: (v) => v.description || dash },
  ];
  return <DataTable bare label={t("nav.items.network-vlans")} rows={network.vlans} rowKey={(v) => v.uuid} columns={columns} actions={(v) => edit(v.uuid)} />;
}

function VipsTable({ network, onChange, readOnly }: TableProps) {
  const { t } = useLanguage();
  type Row = HostNetwork["vips"][number];
  if (network.vips.length === 0) return <Empty text={t("network.empty")} />;
  const edit = objectActions("vip", onChange, readOnly, t);
  const columns: Column<Row>[] = [
    { key: "address", header: t("network.col.address"), priority: "primary", isTitle: true, mono: true, sortable: true, sortValue: (v) => addressSortValue(v.address), cell: (v) => v.address },
    { key: "mode", header: t("network.col.mode"), priority: "primary", sortable: true, sortValue: (v) => v.mode, cell: (v) => v.mode.toUpperCase() },
    { key: "interface", header: t("network.col.interface"), priority: "high", sortable: true, sortValue: (v) => v.interface_label || null, cell: (v) => v.interface_label },
    { key: "vhid", header: "VHID", priority: "medium", tabular: true, sortable: true, sortValue: (v) => numberValue(v.vhid), cell: (v) => v.vhid ?? dash },
    { key: "advskew", header: t("network.col.advskew"), priority: "medium", tabular: true, sortable: true, sortValue: (v) => numberValue(v.advskew), cell: (v) => v.advskew ?? dash },
    { key: "description", header: t("common.description"), priority: "medium", sortable: true, sortValue: (v) => v.description || null, cell: (v) => v.description || dash },
  ];
  return <DataTable bare label={t("nav.items.network-vips")} rows={network.vips} rowKey={(v) => v.uuid} columns={columns} actions={(v) => edit(v.uuid)} />;
}

function GatewaysTable({ network, onChange, readOnly }: TableProps) {
  const { t } = useLanguage();
  type Row = HostNetwork["gateways"][number];
  if (network.gateways.length === 0) return <Empty text={t("network.empty")} />;
  const edit = objectActions("gateway", onChange, readOnly, t);
  const columns: Column<Row>[] = [
    {
      key: "name", header: t("network.col.name"), priority: "primary", isTitle: true, sortable: true, sortValue: (g) => g.name,
      cell: (g) => (
        <>
          {g.name}
          {g.is_default && <Badge tone="info" className="ml-2">{t("network.default")}</Badge>}
          {g.disabled && <Badge tone="neutral" className="ml-2">{t("common.statusDisabled")}</Badge>}
        </>
      ),
    },
    { key: "status", header: t("network.col.status"), priority: "primary", sortable: true, sortValue: (g) => g.status || null, cell: (g) => <Badge tone={statusTone(g.status)}>{g.status || dash}</Badge> },
    { key: "interface", header: t("network.col.interface"), priority: "high", sortable: true, sortValue: (g) => g.interface_label || null, cell: (g) => g.interface_label },
    { key: "address", header: t("network.col.address"), priority: "high", mono: true, sortable: true, sortValue: (g) => addressSortValue(g.address), cell: (g) => g.address || dash },
    { key: "priority", header: t("network.col.priority"), priority: "medium", tabular: true, sortable: true, sortValue: (g) => numberValue(g.priority), cell: (g) => g.priority ?? dash },
  ];
  return <DataTable bare label={t("nav.items.network-gateways")} rows={network.gateways} rowKey={(g) => g.uuid} columns={columns} actions={(g) => edit(g.uuid)} />;
}

function RoutesTable({ network, onChange, readOnly }: TableProps) {
  const { t } = useLanguage();
  type Row = HostNetwork["routes"][number];
  if (network.routes.length === 0) return <Empty text={t("network.empty")} />;
  const edit = objectActions("route", onChange, readOnly, t);
  const columns: Column<Row>[] = [
    { key: "network", header: t("network.col.network"), priority: "primary", isTitle: true, mono: true, sortable: true, sortValue: (r) => addressSortValue(r.network), cell: (r) => r.network },
    { key: "status", header: t("network.col.status"), priority: "primary", sortable: true, sortValue: (r) => (r.disabled ? t("common.statusDisabled") : t("network.active")), cell: (r) => <Badge tone={r.disabled ? "neutral" : "success"}>{r.disabled ? t("common.statusDisabled") : t("network.active")}</Badge> },
    { key: "gateway", header: t("network.col.gateway"), priority: "high", sortable: true, sortValue: (r) => addressSortValue(r.gateway), cell: (r) => r.gateway },
    { key: "description", header: t("common.description"), priority: "medium", sortable: true, sortValue: (r) => r.description || null, cell: (r) => r.description || dash },
  ];
  return <DataTable bare label={t("nav.items.network-routes")} rows={network.routes} rowKey={(r) => r.uuid} columns={columns} actions={(r) => edit(r.uuid)} />;
}
