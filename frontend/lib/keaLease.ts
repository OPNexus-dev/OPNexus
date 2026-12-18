// 1.46 K6: "forget this Kea lease" (backend: kea_lease_delete_service). The preview carries no MAC address, no client id and no host name.
import type { NetworkRisk } from "@/lib/api";

export interface KeaLeasePreview {
  token: string;
  host_id: string;
  host_name: string;
  address: string;
  interface: string;
  subnet: string;
  kind: string;
  risks: NetworkRisk[];
  warnings: NetworkRisk[];
  blocks: NetworkRisk[];
  requires_acknowledgement: boolean;
  can_execute: boolean;
}

// The other node of a Kea pair: it keeps the lease and gives it back at its next sync, so the answer says what its table showed.
export interface KeaLeasePartner {
  host_id: string;
  host_name: string;
  state: "still_has" | "other_device" | "clear" | "not_checked";
}

export interface KeaLeaseResult {
  status: "applied" | "unverified";
  address: string;
  verified: boolean;
  mismatches: string[]; // still_present / unreadable (this firewall); partner_still_has / partner_other_device / partner_not_checked (the pair)
  partner?: KeaLeasePartner | null;
}
