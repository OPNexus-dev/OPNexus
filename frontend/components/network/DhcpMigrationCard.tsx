"use client";

// The card "Move from ISC" at the top of Netzwerk › DHCP (1.44 Phase 2, P2-13/P2-20): only where the ISC plugin is installed. It leads to the report; it reads
// and writes nothing itself. DhcpPanel.tsx already renders it with everything the package needs.
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { DhcpServices } from "@/lib/dhcp";
import { TableProps } from "./shared";

export type DhcpMigrationCardProps = TableProps & { /** What the page knows about the DHCP services of this firewall (null while it loads). */ services: DhcpServices | null };

export function DhcpMigrationCard({ network, services }: DhcpMigrationCardProps) {
  const { t } = useLanguage();
  if (services?.isc.installed !== true) return null;
  return (
    <section className="border-b border-slate-200 px-5 py-3" data-testid="dhcp-migration-card">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold text-slate-700">{t("dhcp.migration.card.title")}</h2>
          <p className="text-xs text-slate-500">{t("dhcp.migration.card.text")}</p>
        </div>
        <Button variant="outline" href={`/network/dhcp/migration?host=${encodeURIComponent(network.host_id)}`} data-testid="dhcp-migration-link">{t("dhcp.migration.card.open")}</Button>
      </div>
    </section>
  );
}
