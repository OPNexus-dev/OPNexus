"use client";

// P2-19 (1.44 Phase 2): CSV export and import of reservations on Netzwerk › DHCP: Kea reservations and dnsmasq hosts (both ways), the ISC assignments
// (export only: OPNexus never writes ISC). The work is in CsvCard.tsx; this file picks the kinds of the services that are installed on the firewall.
import { DhcpServices } from "@/lib/dhcp";
import { CsvKind } from "@/lib/networkCsv";
import { CsvCard } from "./CsvCard";
import { TableProps } from "./shared";

export type DhcpCsvProps = TableProps & { /** What the page knows about the DHCP services of this firewall (null while it loads). */ services: DhcpServices | null };

export function DhcpCsv({ network, readOnly, services }: DhcpCsvProps) {
  if (!services) return null;
  const kinds: CsvKind[] = [];
  if (services.kea.installed === true) kinds.push("kea_reservation");
  if (services.dnsmasq.installed === true) kinds.push("dhcp_host");
  if (services.isc.installed === true) kinds.push("isc_staticmap");
  if (kinds.length === 0) return null;
  return <CsvCard hostId={network.host_id} hostName={network.host_name} kinds={kinds} readOnly={readOnly} testId="dhcp-csv" />;
}
