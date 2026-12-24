"use client";

// The list of the Kea HA peers on Netzwerk › DHCP › High availability (1.47, A-16: it stood under the options before; the texts that say "the list of the HA
// peers further down on this page" are only true when it is on the same page as the HA card). Shown only where Kea is installed (a firewall without Kea has no list).
import { useLanguage } from "@/components/LanguageProvider";
import { NetworkObjectSection } from "@/components/NetworkObjectSection";
import { DhcpServices } from "@/lib/dhcp";
import { TableProps } from "./shared";

export type DhcpKeaPeersProps = TableProps & {
  /** What the page knows about the DHCP services of this firewall (null while it loads). */
  services: DhcpServices | null;
  reloadKey: number;
};

export function DhcpKeaPeers({ network, onChange, readOnly, services, reloadKey }: DhcpKeaPeersProps) {
  const { t } = useLanguage();
  if (services?.kea.installed === false) return null;
  return (
    <div data-testid="dhcp-kea-peers">
      <NetworkObjectSection hostId={network.host_id} kind="kea_peer" title={t("network.kinds.kea_peer")} reloadKey={reloadKey} readOnly={readOnly} onChange={onChange} />
      <p className="px-5 pb-2 text-xs text-slate-500" data-testid="dhcp-kea-peer-hint">{t("dhcp.kea.peer.hint")}</p>
    </div>
  );
}
