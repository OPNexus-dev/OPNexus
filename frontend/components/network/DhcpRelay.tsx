"use client";

// 1.46 V3a: the DHCP relay on Netzwerk › DHCP: the destinations (the DHCP servers the requests are forwarded to) and the relays (one per interface), as the
// generic object lists with add/edit/delete, plus the button that copies the relay configuration to the HA partner. The change flow behind it (preview,
// confirmation, apply, undo) is the one of every other kind; the protection (no relay next to a local DHCP server, one IPv4 destination per interface, IPv4
// only for now, the sync receiver) is the server's and shows up as blocks and risks in the dialog. Not part of a batch (decision D6).
import { useLanguage } from "@/components/LanguageProvider";
import { NetworkObjectSection } from "@/components/NetworkObjectSection";
import { InfoTip } from "@/components/ui/Tooltip";
import { api } from "@/lib/api";
import { useEffect, useState } from "react";
import { HaSyncNow } from "./HaSyncNow";
import { TableProps } from "./shared";

export type DhcpRelayProps = TableProps & { reloadKey: number };

export function DhcpRelay({ network, onChange, readOnly, reloadKey }: DhcpRelayProps) {
  const { t } = useLanguage();
  // The copy button is for a firewall of a cluster only (on a single one there is no partner to copy to).
  const [clustered, setClustered] = useState(false);
  useEffect(() => {
    let cancelled = false;
    Promise.resolve()
      .then(() => api.getHost(network.host_id))
      .then((h) => !cancelled && setClustered(!!h.cluster_name))
      .catch(() => !cancelled && setClustered(false));
    return () => {
      cancelled = true;
    };
  }, [network.host_id]);
  return (
    <section data-testid="dhcp-relay">
      <p className="border-b border-slate-200 bg-slate-50 px-5 py-2 text-xs font-semibold uppercase text-slate-500">
        {t("network.dhcp.relay.title")}
        <InfoTip text={t("network.dhcp.relay.hint")} size={13} className="ml-1 align-middle" />
      </p>
      {/* the destination first: a relay names one */}
      <NetworkObjectSection hostId={network.host_id} kind="dhcrelay_dest" title={t("network.kinds.dhcrelay_dest")} reloadKey={reloadKey} readOnly={readOnly} onChange={onChange} />
      <NetworkObjectSection hostId={network.host_id} kind="dhcrelay_relay" title={t("network.kinds.dhcrelay_relay")} reloadKey={reloadKey} readOnly={readOnly} onChange={onChange} />
      {clustered && <HaSyncNow item="dhcrelay" hostId={network.host_id} hostName={network.host_name} readOnly={readOnly} />}
    </section>
  );
}
