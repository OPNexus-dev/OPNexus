// "Fix in OPNexus" of the security view (P2-17): a failed DNS finding opens the change dialog of the Unbound settings with the safe value filled in.
// Nothing is written here: the dialog does preview, risks, acknowledgement and approval like for any other change.
import type { NetworkKind } from "@/lib/api";

export interface SecurityFix {
  kind: NetworkKind;
  /** The values the dialog starts with (dotted field names of the settings object). */
  preset: Record<string, string>;
}

// The ranges Unbound keeps out of answers from outside (RFC 1918, link-local, unique local): the usual set against DNS rebinding.
export const PRIVATE_RANGES = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,fd00::/8,fe80::/10";

/** Finding id (compliance_service) -> the change that clears it. */
export const SECURITY_FIXES: Readonly<Record<string, SecurityFix>> = {
  dns_dnssec: { kind: "unbound_settings", preset: { "general.dnssec": "1" } },
  dns_identity: { kind: "unbound_settings", preset: { "advanced.hideidentity": "1", "advanced.hideversion": "1" } },
  dns_rebind_protection: { kind: "unbound_settings", preset: { "advanced.privateaddress": PRIVATE_RANGES } },
  dns_query_logging: { kind: "unbound_settings", preset: { "advanced.logqueries": "0", "advanced.logreplies": "0" } },
};

/** The fix of a finding, or null (the id may come from a URL: an inherited name such as "constructor" is no finding). */
export function securityFix(findingId: string): SecurityFix | null {
  return Object.prototype.hasOwnProperty.call(SECURITY_FIXES, findingId) ? SECURITY_FIXES[findingId] : null;
}

/** The link of the security view for a finding, or null when there is no fix for it. It points at Netzwerk › DNS › Settings (1.47); an old link to /network/dns?fix=... is sent there by the layout. */
export function securityFixHref(findingId: string, hostId: string): string | null {
  return securityFix(findingId) ? `/network/dns/settings?host=${encodeURIComponent(hostId)}&fix=${encodeURIComponent(findingId)}` : null;
}
