"use client";

// P2-19 (1.44 Phase 2): CSV export and import of the Unbound host overrides on Netzwerk › DNS (no personal data: the export needs only `hosts.read`).
import { Card } from "@/components/ui/Card";
import { CsvCard } from "./CsvCard";
import { TableProps } from "./shared";

export function DnsCsv({ network, readOnly }: TableProps) {
  return (
    <Card id="dns-csv" className="mb-4 scroll-mt-4 overflow-hidden">
      <CsvCard hostId={network.host_id} hostName={network.host_name} kinds={["dns_host"]} readOnly={readOnly} testId="dns-csv" />
    </Card>
  );
}
