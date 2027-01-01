// Where a failed security finding is put right (1.48 A4). The DNS settings with a safe value to fill in are handled by lib/dnsSecurityFix.ts,
// the cleanup findings by the link to the cleanup list; every other finding leads to the page of OPNexus that shows or changes the thing,
// or, where OPNexus has no page for it, to that page of the firewall itself.

export interface FindingLink {
  href: string;
  /** i18n key of the link text. */
  labelKey: string;
  /** A page of the firewall's own web interface (opens in a new tab). */
  external?: boolean;
}

const host = (hostId: string) => encodeURIComponent(hostId);

const IN_OPNEXUS: Readonly<Record<string, (hostId: string) => [string, string]>> = {
  wan_any_any: (id) => [`/hosts/${host(id)}/policy#live-rules`, "rules"],
  internal_any_any: (id) => [`/hosts/${host(id)}/policy#live-rules`, "rules"],
  rules_documented: (id) => [`/hosts/${host(id)}/policy#live-rules`, "rules"],
  backup_recent: (id) => [`/hosts/${host(id)}/backups`, "backups"],
  firmware_current: () => ["/updates", "updates"],
  ids_enabled: () => ["/ids", "ids"],
  dns_open_resolver: (id) => [`/network/dns/access?host=${host(id)}`, "dns"],
  dns_dot_verify: (id) => [`/network/dns/forwards?host=${host(id)}`, "dns"],
  dhcp_on_wan: (id) => [`/network/dhcp?host=${host(id)}`, "dhcp"],
  dhcp_huge_lease: (id) => [`/network/dhcp?host=${host(id)}`, "dhcp"],
};

const ON_THE_FIREWALL: Readonly<Record<string, string>> = {
  webgui_https: "/system_advanced_admin.php",
  ssh_hardened: "/system_advanced_admin.php",
  snmp_community: "/services_snmp.php",
  ntp_configured: "/services_ntpd.php",
  remote_logging: "/ui/syslog",
};

const own = <T>(table: Readonly<Record<string, T>>, key: string): T | null => (Object.prototype.hasOwnProperty.call(table, key) ? table[key] : null);

export function findingLink(findingId: string, hostId: string, baseUrl: string | null): FindingLink | null {
  const inside = own(IN_OPNEXUS, findingId);
  if (inside) {
    const [href, label] = inside(hostId);
    return { href, labelKey: `security.go.${label}` };
  }
  const path = own(ON_THE_FIREWALL, findingId);
  // Only a web address: what is stored as the firewall's address is never turned into another kind of link.
  return path && baseUrl && /^https?:\/\//i.test(baseUrl) ? { href: baseUrl.replace(/\/+$/, "") + path, labelKey: "security.go.opnsense", external: true } : null;
}
