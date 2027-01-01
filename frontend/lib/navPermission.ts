/**
 * The permission that lets an account look at a page (R29): without it the menu entry is not shown and (A-15) a page opened by a direct link shows
 * `PageLocked` instead of itself. The server refuses the data anyway; this only spares people a page that would show an error. Longest matching prefix wins.
 * One table for the menu and the page lock, in a file of its own so that `AuthGate` does not need the menu to use it.
 */
const NAV_PERMISSION: [string, string][] = [
  ["/dashboard", "hosts.read"], ["/hosts", "hosts.read"], ["/cluster", "hosts.read"], ["/network", "hosts.read"], ["/addresses", "hosts.read"], ["/hostsystem", "hosts.read"], ["/accounts", "hosts.accounts"],
  ["/rules", "policy.read"], ["/analysis", "policy.read"], ["/policy-hierarchy", "policy.read"], ["/groups", "policy.read"],
  ["/aliases", "policy.read"], ["/blocklist", "policy.read"], ["/categories", "policy.read"], ["/nat", "policy.read"],
  ["/ipsec", "vpn.read"], ["/openvpn", "vpn.read"], ["/wireguard", "vpn.read"], ["/vpn", "vpn.read"],
  ["/certificates", "certificates.read"], ["/logs", "logs.read"], ["/security", "security.read"], ["/baselines", "backups.read"], ["/audit", "audit.read"], ["/plugins", "hosts.read"], ["/ids", "hosts.read"],
  ["/updates", "maintenance.read"], ["/rollouts", "maintenance.read"], ["/users", "users.read"], ["/config", "config.export"],
  ["/overlay", "settings.read"], ["/reports", "reports.read"], ["/reports/recertification", "policy.read"], ["/reports/baselines", "backups.read"], ["/approvals", "approvals.read"], ["/blueprints", "policy.read"], ["/guarded-change", "guarded_change.read"],
];

export function navPermission(href: string): string | null {
  let found: [string, string] | null = null;
  for (const entry of NAV_PERMISSION) {
    if ((href === entry[0] || href.startsWith(entry[0] + "/")) && (!found || entry[0].length > found[0].length)) found = entry;
  }
  return found ? found[1] : null;
}

