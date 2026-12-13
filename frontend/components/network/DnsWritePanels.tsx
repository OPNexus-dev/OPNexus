"use client";

// The DNS write panels, P2-16/P2-17 (1.44 Phase 2): host aliases, access lists and dnsmasq domain overrides as generic lists with their own
// add/edit/delete actions, and the settings of Unbound and dnsmasq (one "Change" button each: the settings are ONE object per firewall).
// The change dialog does the rest: preview, risks, acknowledgement, approval. DnsPanel.tsx renders this component; nothing else was changed there.
import { useLanguage } from "@/components/LanguageProvider";
import { NetworkObjectSection } from "@/components/NetworkObjectSection";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { HostDns } from "@/lib/dns";
import { SlidersHorizontal } from "lucide-react";
import { SectionCard } from "./DnsBits";
import { TableProps } from "./shared";

export type DnsWritePanelsProps = TableProps & { /** The cached inventory of the firewall (null while it loads or when it could not be read). */ dns: HostDns | null; reloadKey: number };

const LISTS = ["dns_host_alias", "dns_acl", "dnsmasq_domain", "dns_dnsbl"] as const;
const ANCHOR = { dns_host_alias: "dns-aliases", dns_acl: "dns-acl-edit", dnsmasq_domain: "dns-dnsmasq-domains", dns_dnsbl: "dns-dnsbl-edit" } as const;

export function DnsWritePanels({ network, onChange, readOnly, reloadKey }: DnsWritePanelsProps) {
  const { t } = useLanguage();
  const hostId = network.host_id;
  return (
    <>
      {LISTS.map((kind) => (
        <Card key={kind} id={ANCHOR[kind]} className="mb-4 scroll-mt-4 overflow-hidden">
          <NetworkObjectSection hostId={hostId} kind={kind} title={t(`network.dns.writeTitle.${kind}`)} reloadKey={reloadKey} readOnly={readOnly} onChange={onChange} />
        </Card>
      ))}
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
    </>
  );
}
