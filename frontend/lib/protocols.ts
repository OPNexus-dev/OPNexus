import type { InterfaceOption } from "@/lib/api";

// The protocols everyone needs, always first and always present - also when no firewall answered the live list.
// "TCP/UDP" is a real OPNsense choice (one rule for both, e.g. DNS on port 53); a plain "tcp" or "udp" is not enough there.
const COMMON: InterfaceOption[] = [
  { name: "any", label: "any" },
  { name: "TCP", label: "TCP" },
  { name: "UDP", label: "UDP" },
  { name: "TCP/UDP", label: "TCP/UDP" },
  { name: "ICMP", label: "ICMP" },
];

/** Fallback while the live list is not (yet) available. */
export const PROTOCOL_FALLBACK: InterfaceOption[] = COMMON;

const ICMP6_NAMES = new Set(["ipv6-icmp", "icmpv6", "icmp6", "58"]);

/** IPV6-ICMP is a protocol of IPv6-only rules (backend: services/rule_family.py): with IPv4 in a rule the firewall could not load its ruleset. */
export function icmp6Conflict(protocol: string, ipprotocol: string): boolean {
  return ipprotocol !== "inet6" && ICMP6_NAMES.has(protocol.trim().toLowerCase());
}

/**
 * The options for a protocol select: the common ones first, then the rest of the live list alphabetically.
 * A stored value that is not in the list (a different spelling such as "tcp", or a protocol this firewall lacks) stays selectable.
 * OPNsense treats the spelling of tcp/udp/icmp case-insensitively, so "tcp" is shown as the entry "TCP" instead of a duplicate.
 * IPV6-ICMP is offered for the IP version IPv6 only; a value already chosen stays selected (the form then says what is wrong with it).
 */
export function protocolSelect(live: InterfaceOption[], current: string, ipprotocol: string): { options: InterfaceOption[]; value: string } {
  const lower = (s: string) => s.toLowerCase();
  const common = new Set(COMMON.map((o) => lower(o.name)));
  const rest = live.filter((o) => !common.has(lower(o.name)));
  const options = [...COMMON, ...rest].filter((o) => !icmp6Conflict(o.name, ipprotocol));
  const match = options.find((o) => lower(o.name) === lower(current));
  if (match) return { options, value: match.name };
  return { options: [{ name: current, label: current }, ...options], value: current };
}
