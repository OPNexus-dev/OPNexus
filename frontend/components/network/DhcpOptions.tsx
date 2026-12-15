"use client";

// P2-14 (1.44 Phase 2): own DHCP options, network boot (PXE) and tags on Netzwerk › DHCP, as the generic object lists with add/edit/delete. A service that
// is not installed has no list here (a firewall without Kea has no Kea options); one that is only switched off keeps its lists (the entries still exist).
import { useLanguage } from "@/components/LanguageProvider";
import { NetworkObjectSection } from "@/components/NetworkObjectSection";
import { DhcpServices } from "@/lib/dhcp";
import { NetworkKind } from "@/lib/api";
import { TableProps } from "./shared";

export type DhcpOptionsProps = TableProps & {
  /** What the page knows about the DHCP services of this firewall (null while it loads). */
  services: DhcpServices | null;
  reloadKey: number;
};

const LISTS: { kind: NetworkKind; service: "kea" | "dnsmasq" }[] = [
  { kind: "kea_option", service: "kea" },
  { kind: "kea_peer", service: "kea" },
  { kind: "dnsmasq_option", service: "dnsmasq" },
  { kind: "dnsmasq_boot", service: "dnsmasq" },
  { kind: "dnsmasq_tag", service: "dnsmasq" },
];

export function DhcpOptions({ network, onChange, readOnly, services, reloadKey }: DhcpOptionsProps) {
  const { t } = useLanguage();
  const shown = LISTS.filter((l) => services?.[l.service].installed !== false);
  if (shown.length === 0) return null;
  return (
    <div data-testid="dhcp-options">
      <p className="border-b border-slate-200 bg-slate-50 px-5 py-2 text-xs font-semibold uppercase text-slate-500">{t("network.dhcp.options.title")}</p>
      {shown.map((l) => (
        <div key={l.kind}>
          <NetworkObjectSection hostId={network.host_id} kind={l.kind} title={t(`network.kinds.${l.kind}`)} reloadKey={reloadKey} readOnly={readOnly} onChange={onChange} />
          {l.kind === "kea_peer" && <p className="px-5 pb-2 text-xs text-slate-500" data-testid="dhcp-kea-peer-hint">{t("dhcp.kea.peer.hint")}</p>}
        </div>
      ))}
    </div>
  );
}
