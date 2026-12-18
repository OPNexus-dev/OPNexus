"use client";

import { useLanguage } from "@/components/LanguageProvider";
import { Badge, BadgeTone } from "@/components/ui/Badge";
import { Card } from "@/components/ui/Card";
import { EmptyState } from "@/components/ui/EmptyState";
import { Skeleton } from "@/components/ui/Skeleton";
import { Column, DataTable } from "@/components/ui/DataTable";
import { PageHeader } from "@/components/ui/PageHeader";
import { NetworkChangeModal } from "@/components/NetworkChangeModal";
import { NetworkCompare } from "@/components/NetworkCompare";
import { NetworkObjectSection } from "@/components/NetworkObjectSection";
import { Button } from "@/components/ui/Button";
import { DhcpPanel } from "@/components/network/DhcpPanel";
import { DnsFleet, DnsScopeToggle } from "@/components/network/DnsFleet";
import { DnsPanel } from "@/components/network/DnsPanel";
import { Change, Empty, TableProps, dash, objectActions } from "@/components/network/shared";
import { api, Host, HostNetwork, NetworkKind } from "@/lib/api";
import type { DnsScope } from "@/lib/dns";
import { NETWORK_CHANGED_EVENT } from "@/lib/events";
import { securityFix } from "@/lib/dnsSecurityFix";
import { useReadOnlyFor } from "@/lib/useReadOnly";
import { AlertTriangle, Cable, Plus } from "lucide-react";
import { useParams, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useRef, useState } from "react";

type Section = "interfaces" | "vlans" | "vips" | "gateways" | "routes" | "dns" | "dhcp" | "devices" | "compare";

const HOST_KEY = "opnexus-network-host";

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

// useSearchParams needs a Suspense boundary: the global search opens a page with ?host=<firewall id> (and ?q=, read by the DNS panel).
export default function NetworkPage() {
  return (
    <Suspense fallback={<Skeleton className="h-64 w-full" />}>
      <NetworkContent />
    </Suspense>
  );
}

function NetworkContent() {
  const { t, errorMessage } = useLanguage();
  const params = useSearchParams();
  const urlHost = params.get("host") ?? "";   // a link from the global search names its firewall; it wins over the remembered one
  const fixId = params.get("fix") ?? "";    // "Fix in OPNexus" of the security view: opens the dialog once, with the value that clears the finding
  const urlHostRef = useRef(urlHost);
  urlHostRef.current = urlHost;
  const [hosts, setHosts] = useState<Host[] | null>(null);
  const [hostId, setHostId] = useState<string>("");
  const [network, setNetwork] = useState<HostNetwork | null>(null);
  const [error, setError] = useState<string | null>(null);
  // The sub-navigation in the header picks the section; the path is the single source of truth.
  const { tab } = useParams<{ tab: string }>();
  const section: Section = (["interfaces", "vlans", "vips", "gateways", "routes", "dns", "dhcp", "devices", "compare"].includes(tab) ? tab : "interfaces") as Section;
  const [change, setChange] = useState<Change | null>(null);
  const readOnly = useReadOnlyFor("hosts.prepare", "hosts.operate");
  const [reloadKey, setReloadKey] = useState(0);
  const shownHost = useRef("");
  const fixOpened = useRef("");
  // Netzwerk › DNS: one firewall in detail or the fleet (1.44, WP-12b); the DNS panel carries its own add button and the forward lists.
  const [dnsScope, setDnsScope] = useState<DnsScope>("host");
  const fleet = section === "dns" && dnsScope === "fleet";

  // A change that was applied by a card of its own (the CSV import, P2-19) asks for the inventory to be read again.
  useEffect(() => {
    const again = () => setReloadKey((k) => k + 1);
    window.addEventListener(NETWORK_CHANGED_EVENT, again);
    return () => window.removeEventListener(NETWORK_CHANGED_EVENT, again);
  }, []);

  useEffect(() => {
    api
      .listHosts()
      .then((list) => {
        setHosts(list);
        // The chosen firewall survives switching between the sub-pages.
        let remembered = "";
        try { remembered = sessionStorage.getItem(HOST_KEY) ?? ""; } catch { /* storage may be blocked */ }
        setHostId(list.find((h) => h.id === (urlHostRef.current || remembered))?.id ?? list.find((h) => h.id === remembered)?.id ?? list[0]?.id ?? "");
      })
      .catch((e) => setError(errorMessage(e, "network.loadFailed")));
  }, [errorMessage]);

  // The page stays mounted when the global search opens it for another firewall.
  useEffect(() => {
    if (!urlHost || !hosts?.some((h) => h.id === urlHost)) return;
    setHostId(urlHost);
    try { sessionStorage.setItem(HOST_KEY, urlHost); } catch { /* ignore */ }
  }, [urlHost, hosts]);

  useEffect(() => {
    if (!hostId || section === "compare" || fleet) return;
    let cancelled = false;
    setError(null);
    // Switching host clears the view; a reload after a change keeps it so an open dialog is not torn down.
    if (shownHost.current !== hostId) {
      setNetwork(null);
      shownHost.current = hostId;
    }
    api
      .getHostNetwork(hostId)
      .then((data) => !cancelled && setNetwork(data))
      .catch((e) => !cancelled && setError(errorMessage(e, "network.loadFailed")))
    return () => {
      cancelled = true;
    };
  }, [hostId, errorMessage, reloadKey, section, fleet]);

  useEffect(() => {
    const fix = securityFix(fixId);
    if (!fix || readOnly || !network || section !== "dns" || network.host_id !== urlHost || fixOpened.current === fixId + urlHost) return;
    fixOpened.current = fixId + urlHost;
    setChange({ kind: fix.kind, action: "set", preset: fix.preset });
  }, [fixId, urlHost, network, section, readOnly]);

  if (section === "compare") {
    return (
      <div>
        <PageHeader title={t("nav.items.network-compare")} />
        <NetworkCompare readOnly={readOnly} />
      </div>
    );
  }

  const modalHostId = change?.hostId ?? hostId;
  const modalHost = hosts?.find((h) => h.id === modalHostId);
  const current = hosts?.find((h) => h.id === modalHostId);
  const peers = current?.cluster_name
    ? (hosts ?? []).filter((h) => h.cluster_name === current.cluster_name && h.id !== current.id).map((h) => ({ id: h.id, name: h.name }))
    : [];

  if (hosts && hosts.length === 0) {
    return (
      <div>
        <PageHeader title={t(`nav.items.network-${section}`)} />
        <EmptyState icon={Cable} title={t("drift.noHosts")} />
      </div>
    );
  }

  return (
    <div>
      <PageHeader
        title={t(`nav.items.network-${section}`)}
        actions={hosts ? (
          <>
            {section === "dns" && <DnsScopeToggle value={dnsScope} onChange={setDnsScope} />}
            {!fleet && (
              <label className="flex items-center gap-2 text-sm text-slate-600">
                {t("network.host")}
                <select
                  value={hostId}
                  onChange={(e) => {
                    setHostId(e.target.value);
                    try { sessionStorage.setItem(HOST_KEY, e.target.value); } catch { /* ignore */ }
                  }}
                  className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm"
                >
                  {hosts.map((h) => (
                    <option key={h.id} value={h.id}>
                      {h.name}
                    </option>
                  ))}
                </select>
              </label>
            )}
          </>
        ) : undefined}
      />

      {fleet && (
        <DnsFleet
          onOpenHost={(id) => {
            setHostId(id);
            try { sessionStorage.setItem(HOST_KEY, id); } catch { /* ignore */ }
            setDnsScope("host");
          }}
        />
      )}
      {!fleet && error && <p className="mb-4 text-sm text-red-600">{error}</p>}
      {!fleet && !network && !error && <Skeleton className="h-64 w-full" />}

      {!fleet && network && section === "dns" && (
        <>
          <Notices network={network} />
          <DnsPanel network={network} onChange={setChange} readOnly={readOnly} reloadKey={reloadKey} />
        </>
      )}
      {!fleet && network && section !== "dns" && (
        <>
          <Notices network={network} />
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
            {section === "dhcp" && <DhcpPanel network={network} onChange={setChange} readOnly={readOnly} reloadKey={reloadKey} />}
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
      )}
      {change && (
        <NetworkChangeModal
          key={`${modalHostId}:${change.kind}:${change.action}:${change.uuid ?? ""}`}
          hostId={modalHostId}
          hostName={modalHost?.name ?? ""}
          peers={peers}
          onTransfer={(peer, fields) =>
            setChange({ kind: change.kind, action: "add", preset: fields, hostId: peer.id, hostName: peer.name })
          }
          kind={change.kind}
          action={change.action}
          uuid={change.uuid}
          preset={change.preset}
          onClose={() => setChange(null)}
          onDone={() => setReloadKey((k) => k + 1)}
        />
      )}
    </div>
  );
}

function Notices({ network }: { network: HostNetwork }) {
  const { t } = useLanguage();
  return (
    <div className="mb-4 space-y-2">
      {network.management_device ? (
        <p className="flex items-start gap-2 text-sm text-slate-600">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600" aria-hidden />
          <span>{t("network.managementNote", { device: network.management_device })}</span>
        </p>
      ) : (
        <p className="text-sm text-slate-500">{t("network.managementUnknown")}</p>
      )}
      {network.unavailable.length > 0 && (
        <p className="text-sm text-amber-700">
          {t("network.unavailable", { sections: network.unavailable.map((s) => t(`network.sections.${s}`)).join(", ") })}
        </p>
      )}
      {!network.can_configure_interfaces && (
        <p className="text-sm text-slate-500">{t("network.cannotConfigure")}</p>
      )}
    </div>
  );
}

function InterfacesTable({ network, onChange, readOnly }: TableProps) {
  const { t } = useLanguage();
  type Row = HostNetwork["interfaces"][number];
  if (network.interfaces.length === 0) return <Empty text={t("network.empty")} />;
  const edit = objectActions("interface", onChange, readOnly, t);
  const columns: Column<Row>[] = [
    {
      key: "device", header: t("network.col.device"), priority: "primary", isTitle: true, mono: true,
      cell: (i) => (<>{i.device}{i.is_management && <Badge tone="warning" className="ml-2">{t("network.management")}</Badge>}</>),
    },
    { key: "status", header: t("network.col.status"), priority: "primary", cell: (i) => <Badge tone={statusTone(i.status)}>{i.status}</Badge> },
    { key: "name", header: t("network.col.name"), priority: "high", cell: (i) => (i.identifier ? `${i.description || i.identifier} (${i.identifier})` : <span className="text-slate-400">{t("network.unassigned")}</span>) },
    {
      key: "addresses", header: t("network.col.addresses"), priority: "medium", mono: true,
      cell: (i) => i.addresses.length === 0 ? dash : i.addresses.map((a) => (
        <div key={a.address + (a.vhid ?? "")}>
          {a.address}
          {a.vhid && <span className="ml-2 text-slate-500">CARP vhid {a.vhid}{a.carp_status ? ` · ${a.carp_status}` : ""}</span>}
        </div>
      )),
    },
    { key: "type", header: t("network.col.type"), priority: "medium", cell: (i) => [i.ipv4_type, i.ipv6_type].filter(Boolean).join(" / ") || dash },
    { key: "vlan", header: t("network.col.vlan"), priority: "low", cell: (i) => (i.vlan_tag ? `${i.vlan_tag} (${i.vlan_parent ?? "?"})` : dash) },
  ];
  return (
    <DataTable
      bare label={t("nav.items.network-interfaces")} rows={network.interfaces} rowKey={(i) => i.device} columns={columns}
      actions={network.can_configure_interfaces ? (i) => (i.assigned && i.identifier ? edit(i.identifier) : []) : undefined}
    />
  );
}

function VlansTable({ network, onChange, readOnly }: TableProps) {
  const { t } = useLanguage();
  type Row = HostNetwork["vlans"][number];
  if (network.vlans.length === 0) return <Empty text={t("network.empty")} />;
  const edit = objectActions("vlan", onChange, readOnly, t);
  const columns: Column<Row>[] = [
    { key: "device", header: t("network.col.device"), priority: "primary", isTitle: true, mono: true, cell: (v) => v.device ?? dash },
    { key: "tag", header: t("network.col.tag"), priority: "primary", tabular: true, cell: (v) => v.tag },
    { key: "parent", header: t("network.col.parent"), priority: "high", mono: true, cell: (v) => v.parent },
    { key: "pcp", header: t("network.col.pcp"), priority: "medium", cell: (v) => v.pcp ?? dash },
    { key: "description", header: t("common.description"), priority: "medium", cell: (v) => v.description || dash },
  ];
  return <DataTable bare label={t("nav.items.network-vlans")} rows={network.vlans} rowKey={(v) => v.uuid} columns={columns} actions={(v) => edit(v.uuid)} />;
}

function VipsTable({ network, onChange, readOnly }: TableProps) {
  const { t } = useLanguage();
  type Row = HostNetwork["vips"][number];
  if (network.vips.length === 0) return <Empty text={t("network.empty")} />;
  const edit = objectActions("vip", onChange, readOnly, t);
  const columns: Column<Row>[] = [
    { key: "address", header: t("network.col.address"), priority: "primary", isTitle: true, mono: true, cell: (v) => v.address },
    { key: "mode", header: t("network.col.mode"), priority: "primary", cell: (v) => v.mode.toUpperCase() },
    { key: "interface", header: t("network.col.interface"), priority: "high", cell: (v) => v.interface_label },
    { key: "vhid", header: "VHID", priority: "medium", tabular: true, cell: (v) => v.vhid ?? dash },
    { key: "advskew", header: t("network.col.advskew"), priority: "medium", tabular: true, cell: (v) => v.advskew ?? dash },
    { key: "description", header: t("common.description"), priority: "medium", cell: (v) => v.description || dash },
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
      key: "name", header: t("network.col.name"), priority: "primary", isTitle: true,
      cell: (g) => (
        <>
          {g.name}
          {g.is_default && <Badge tone="info" className="ml-2">{t("network.default")}</Badge>}
          {g.disabled && <Badge tone="neutral" className="ml-2">{t("common.statusDisabled")}</Badge>}
        </>
      ),
    },
    { key: "status", header: t("network.col.status"), priority: "primary", cell: (g) => <Badge tone={statusTone(g.status)}>{g.status || dash}</Badge> },
    { key: "interface", header: t("network.col.interface"), priority: "high", cell: (g) => g.interface_label },
    { key: "address", header: t("network.col.address"), priority: "high", mono: true, cell: (g) => g.address || dash },
    { key: "priority", header: t("network.col.priority"), priority: "medium", tabular: true, cell: (g) => g.priority ?? dash },
  ];
  return <DataTable bare label={t("nav.items.network-gateways")} rows={network.gateways} rowKey={(g) => g.uuid} columns={columns} actions={(g) => edit(g.uuid)} />;
}

function RoutesTable({ network, onChange, readOnly }: TableProps) {
  const { t } = useLanguage();
  type Row = HostNetwork["routes"][number];
  if (network.routes.length === 0) return <Empty text={t("network.empty")} />;
  const edit = objectActions("route", onChange, readOnly, t);
  const columns: Column<Row>[] = [
    { key: "network", header: t("network.col.network"), priority: "primary", isTitle: true, mono: true, cell: (r) => r.network },
    { key: "status", header: t("network.col.status"), priority: "primary", cell: (r) => <Badge tone={r.disabled ? "neutral" : "success"}>{r.disabled ? t("common.statusDisabled") : t("network.active")}</Badge> },
    { key: "gateway", header: t("network.col.gateway"), priority: "high", cell: (r) => r.gateway },
    { key: "description", header: t("common.description"), priority: "medium", cell: (r) => r.description || dash },
  ];
  return <DataTable bare label={t("nav.items.network-routes")} rows={network.routes} rowKey={(r) => r.uuid} columns={columns} actions={(r) => edit(r.uuid)} />;
}
