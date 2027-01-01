// The sub-pages of the areas that are split into pages of their own (DESIGN-IA 1.48): the pure part (no DOM, no React), so that every address and every
// old link can be tested. The sub-pages of DNS and DHCP live in lib/networkSubpages.ts, those of Guarded Change in lib/guardedChangeSubpages.ts.
// The first page of an area is its default; the others have their own address (never a ?tab= and never an #anchor).

export interface AreaPage {
  key: string;
  href: string;
  /** i18n key of the name (link row and browser title). */
  labelKey: string;
}

const page = (key: string, href: string, labelKey: string): AreaPage => ({ key, href, labelKey });

export const AREAS = {
  updates: [
    page("firmware", "/updates", "updates.tab.firmware"), page("audit", "/updates/audit", "updates.tab.audit"),
    page("rollouts", "/rollouts", "areaNav.rollouts"), page("plans", "/rollouts/plans", "rollouts.tab.plans"), page("windows", "/rollouts/windows", "rollouts.tab.windows"),
  ],
  groups: [page("groups", "/groups", "areaNav.groups"), page("hierarchy", "/policy-hierarchy", "areaNav.hierarchy"), page("categories", "/categories", "areaNav.categories")],
  interfaces: [page("interfaces", "/network/interfaces", "nav.items.network-interfaces"), page("vlans", "/network/vlans", "nav.items.network-vlans"), page("devices", "/network/devices", "nav.items.network-devices")],
  routing: [page("gateways", "/network/gateways", "nav.items.network-gateways"), page("routes", "/network/routes", "nav.items.network-routes")],
  base: [
    page("compare", "/hostsystem/fleet", "areaNav.compare"), page("tunables", "/hostsystem/tunables", "nav.items.hostsystem-tunables"), page("cron", "/hostsystem/cron", "nav.items.hostsystem-cron"),
    page("syslog", "/hostsystem/syslog", "nav.items.hostsystem-syslog"), page("rollouts", "/hostsystem/rollouts", "fleetSettings.tabs.rollouts"),
  ],
  nat: [
    page("port-forward", "/nat", "nat.tab.port_forward"), page("one-to-one", "/nat/one-to-one", "nat.tab.one_to_one"), page("outbound", "/nat/outbound", "nat.tab.outbound_nat"),
    page("npt", "/nat/npt", "areaNav.npt"), page("live", "/nat/live", "nat.liveDrift"),
  ],
  rules: [page("managed", "/rules", "rules.managed"), page("live", "/rules/live", "rules.live"), page("lifecycle", "/rules/lifecycle", "ruleLifecycle.tab")],
  aliases: [page("managed", "/aliases", "rules.managed"), page("live", "/aliases/live", "rules.live")],
  analysis: [page("query", "/analysis", "analysis.tabs.query"), page("cleanup", "/analysis/cleanup", "analysis.tabs.cleanup")],
  plugins: [page("plugins", "/plugins", "plugins.tab.plugins"), page("jobs", "/plugins/jobs", "plugins.tab.jobs")],
  certificates: [page("live", "/certificates", "certs.tabLive"), page("trust", "/certificates/trust", "certs.tabTrust"), page("acme", "/certificates/acme", "certs.tabAcme")],
  users: [page("users", "/users", "areaNav.users"), page("roles", "/users/roles", "areaNav.roles")],
} as const satisfies Record<string, readonly AreaPage[]>;

export type AreaKey = keyof typeof AREAS;

/** The page of an area a path belongs to ("/rules/live" -> "live"; anything else below the area -> its default). */
export function areaViewOf(area: AreaKey, pathname: string | null | undefined): string {
  const pages: readonly AreaPage[] = AREAS[area];
  return pages.find((p) => p.href === pathname)?.key ?? pages[0].key;
}

/** i18n key of the name of a sub-page that has no menu entry of its own (browser title), or null. */
export function areaTitleKey(pathname: string | null | undefined): string | null {
  for (const pages of Object.values(AREAS) as readonly (readonly AreaPage[])[]) {
    const found = pages.findIndex((p) => p.href === pathname);
    if (found > 0) return pages[found].labelKey;
  }
  return null;
}

// Old links of the settings page (/settings#<anchor>): every anchor that the app or a mail ever used.
export const SETTINGS_ANCHORS: Readonly<Record<string, string>> = {
  account: "/settings/account", password: "/settings/account", "two-factor": "/settings/account",
  appearance: "/settings/appearance", language: "/settings/appearance",
  notifications: "/settings/notifications", channels: "/settings/notifications", "system-notifications": "/settings/notification-limits", "system-integrations": "/settings/notifications",
  access: "/settings/sign-in", "system-security": "/settings/sign-in",
  sso: "/settings/sso", duties: "/settings/duties", "rule-lifecycle": "/settings/rule-lifecycle", cleanup: "/settings/rule-lifecycle",
  roles: "/users/roles",
  proxy: "/settings/address", "web-certificate": "/settings/web-certificate", "gui-access": "/settings/gui-access",
  approvals: "/settings/approvals", "approval-areas": "/settings/approvals",
  operation: "/settings/operation", "system-operation": "/settings/operation", "system-monitoring": "/settings/operation", logs: "/settings/logs",
  data: "/settings/backups", backups: "/settings/backups", "git-export": "/settings/git-export", "audit-export": "/settings/audit-export",
  system: "/settings/updates", "opnexus-update": "/settings/updates", ha: "/settings/ha",
  setup: "/setup", about: "/about",
};

const NAT_TYPES: Readonly<Record<string, string>> = {
  "port-forward": "/nat", "one-to-one": "/nat/one-to-one", "outbound-nat": "/nat/outbound", npt: "/nat/npt", "live-drift": "/nat/live",
};

// pathname -> the query parameter that used to choose the tab, and where each of its values lives now.
const TAB_PARAMS: Readonly<Record<string, { param: string; to: Readonly<Record<string, string>> }>> = {
  "/nat": { param: "type", to: NAT_TYPES },
  "/rules": { param: "tab", to: { managed: "/rules", live: "/rules/live", lifecycle: "/rules/lifecycle" } },
  "/aliases": { param: "tab", to: { managed: "/aliases", live: "/aliases/live" } },
  "/analysis": { param: "tab", to: { query: "/analysis", cleanup: "/analysis/cleanup" } },
  "/rollouts": { param: "tab", to: { runs: "/rollouts", plans: "/rollouts/plans", windows: "/rollouts/windows" } },
  "/plugins": { param: "tab", to: { plugins: "/plugins", jobs: "/plugins/jobs", ids: "/ids" } },
};

/**
 * Where an address of an earlier release leads (router.replace), or null when the address is current. Every other query value and, where the page
 * still needs it, the anchor stay.
 */
export function legacyAddress(pathname: string, search: string, hash: string): string | null {
  const params = new URLSearchParams(search);
  const anchor = hash.replace(/^#/, "");
  const query = () => { const text = params.toString(); return text ? `?${text}` : ""; };

  if (pathname === "/settings") return Object.prototype.hasOwnProperty.call(SETTINGS_ANCHORS, anchor) ? `${SETTINGS_ANCHORS[anchor]}${query()}` : null;

  const host = /^\/hosts\/([^/]+)$/.exec(pathname);
  if (host && host[1] !== "new") {
    if (anchor === "backups") return `${pathname}/backups${query()}`;
    if (anchor === "live-rules") return `${pathname}/policy${query()}#live-rules`;      // the anchor opens the section there
    return null;
  }

  if (pathname === "/certificates") return params.get("cert") ? `/certificates/trust${query()}` : null;

  const rule = Object.prototype.hasOwnProperty.call(TAB_PARAMS, pathname) ? TAB_PARAMS[pathname] : null;
  if (!rule || !params.has(rule.param)) return null;
  const value = params.get(rule.param) ?? "";
  params.delete(rule.param);
  const target = Object.prototype.hasOwnProperty.call(rule.to, value) ? rule.to[value] : pathname;      // an unknown value: the page itself
  return `${target}${query()}`;
}
