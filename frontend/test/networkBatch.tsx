// Test harness of the batch change (1.44 Phase 2, P2-06). The batch dialog has no entry in the interface yet: the packages that build batches (the CSV
// import, a migration) mount it. Until then this is the way to look at it: `BatchHarness` is a button that opens the dialog with a sample batch of
// example data (documentation addresses only), and `sampleBatch` is the shape such a package hands over. Used by tests; never by a page.
import { useState } from "react";
import { NetworkBatchModal } from "@/components/network/NetworkBatchModal";
import { batchRef, type BatchRequest } from "@/lib/networkBatch";

/** A subnet, a reservation inside it that points to the subnet's row, a host override and a change of an existing host override. */
export function sampleBatch(): BatchRequest {
  return {
    source: "csv",
    label: "sample import",
    items: [
      { kind: "kea_subnet", action: "add", fields: { subnet: "192.0.2.0/24", pools: "192.0.2.100-192.0.2.150" } },
      { kind: "kea_reservation", action: "add", fields: { subnet: batchRef(0), ip_address: "192.0.2.50", hw_address: "00:00:5e:00:53:50", hostname: "printer-1" } },
      { kind: "dns_host", action: "add", fields: { hostname: "host-a", domain: "example.test", rr: "A", server: "192.0.2.10" } },
      { kind: "dns_host", action: "set", uuid: "00000000-0000-4000-8000-000000000701", fields: { server: "192.0.2.11" } },
    ],
  };
}

export function BatchHarness({ hostId, hostName, request = sampleBatch(), onDone = () => {} }: { hostId: string; hostName: string; request?: BatchRequest; onDone?: () => void }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button type="button" onClick={() => setOpen(true)}>open batch</button>
      {open && <NetworkBatchModal hostId={hostId} hostName={hostName} request={request} onClose={() => setOpen(false)} onDone={onDone} />}
    </>
  );
}
