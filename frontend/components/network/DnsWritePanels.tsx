"use client";

// The DNS write panels, P2-16/P2-17 (1.44 Phase 2): host aliases, access lists, dnsmasq domain overrides and blocklist policies as generic lists with their own
// add/edit/delete actions, and the settings of Unbound and dnsmasq (one "Change" button each: the settings are ONE object per firewall).
// The change dialog does the rest: preview, risks, acknowledgement, approval. Since 1.47 (A-16) each card is placed on the sub-page it belongs to by DnsPanel.tsx
// (aliases: Entries, domain overrides: Forwarding, access list and blocklist policies: Access and blocklists, settings: Settings).
import { useLanguage } from "@/components/LanguageProvider";
import { NetworkObjectSection } from "@/components/NetworkObjectSection";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { HostDns } from "@/lib/dns";
import { SlidersHorizontal } from "lucide-react";
import { SectionCard } from "./DnsBits";
import { TableProps } from "./shared";

export type DnsWritePanelsProps = TableProps & { /** The cached inventory of the firewall (null while it loads or when it could not be read). */ dns: HostDns | null; reloadKey: number };

export type DnsWriteKind = "dns_host_alias" | "dns_acl" | "dnsmasq_domain" | "dns_dnsbl";
const ANCHOR = { dns_host_alias: "dns-aliases", dns_acl: "dns-acl-edit", dnsmasq_domain: "dns-dnsmasq-domains", dns_dnsbl: "dns-dnsbl-edit" } as const;

/** One live list of the write panels (add, edit and delete through the change dialog). */
export function DnsWriteList({ network, onChange, readOnly, reloadKey, kind }: Omit<DnsWritePanelsProps, "dns"> & { kind: DnsWriteKind }) {
  const { t } = useLanguage();
  return (
    <Card id={ANCHOR[kind]} className="mb-4 scroll-mt-4 overflow-hidden">
      <NetworkObjectSection hostId={network.host_id} kind={kind} title={t(`network.dns.writeTitle.${kind}`)} reloadKey={reloadKey} readOnly={readOnly} onChange={onChange} />
    </Card>
  );
}

/** The two buttons that change the settings of Unbound and of dnsmasq. */
export function DnsSettingsEdit({ onChange, readOnly }: Pick<DnsWritePanelsProps, "onChange" | "readOnly">) {
  const { t } = useLanguage();
  return (
    <SectionCard id="dns-settings-edit" title={t("network.dns.editSettings")} info={t("network.dns.editSettingsInfo")}>
      <div className="flex flex-wrap gap-2 px-5 py-4">
        {(["unbound_settings", "dnsmasq_settings"] as const).map((kind) => (
          <Button key={kind} variant="outline" disabled={readOnly} data-testid={`edit-${kind}`} onClick={() => onChange({ kind, action: "set" })}>
            <SlidersHorizontal size={16} />
            {t(`network.dns.edit.${kind}`)}
          </Button>
        ))}
      </div>
    </SectionCard>
  );
}
