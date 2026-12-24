// Sub-pages of Netzwerk (1.47, A-16): the pure part (no DOM, no React) so that every old address, anchor and link target can be tested with Vitest.
// Pattern for every area that has sub-pages:
//   /network/<area>            the default sub-page (one address for one page: the default has NO slug of its own)
//   /network/<area>/<slug>     the others; slugs are English and the same in every language
// What is shown on a sub-page lives in components/network (DnsPanel.tsx, ...); this file only knows the names, the addresses and the way old links lead to the new ones.
import { securityFix } from "@/lib/dnsSecurityFix";

export interface SubPage {
  /** The last path segment; "" for the default sub-page. */
  slug: string;
  /** i18n key of the name (tab strip and browser title). */
  labelKey: string;
}

export type SubPageArea = "dns" | "dhcp";

export const SUBPAGES: Readonly<Record<SubPageArea, readonly SubPage[]>> = {
  dns: [
    { slug: "", labelKey: "network.subpages.dns.entries" },
    { slug: "forwards", labelKey: "network.subpages.dns.forwards" },
    { slug: "access", labelKey: "network.subpages.dns.access" },
    { slug: "settings", labelKey: "network.subpages.dns.settings" },
    { slug: "diagnostics", labelKey: "network.subpages.dns.diagnostics" },
    { slug: "fleet", labelKey: "network.subpages.dns.fleet" },
  ],
  dhcp: [
    { slug: "", labelKey: "network.subpages.dhcp.overview" },
    { slug: "assignments", labelKey: "network.subpages.dhcp.assignments" },
    { slug: "service", labelKey: "network.subpages.dhcp.service" },
    { slug: "ha", labelKey: "network.subpages.dhcp.ha" },
  ],
};

/** Paths below an area that belong to a page of their own and are never a sub-page slug (a static route wins against [sub], this keeps it that way). */
export const RESERVED_SLUGS: Readonly<Record<string, readonly string[]>> = { dhcp: ["migration"] };

/** i18n key of the label of the strip, per area (the strip is a navigation, not a tab list). */
export const NAV_LABEL_KEY: Readonly<Record<SubPageArea, string>> = { dns: "network.subpages.dns.navLabel", dhcp: "network.subpages.dhcp.navLabel" };

export function hasSubPages(area: string): area is SubPageArea {
  return Object.prototype.hasOwnProperty.call(SUBPAGES, area);
}

/** The sub-pages of an area (empty when it has none). */
export function subPagesOf(area: string): readonly SubPage[] {
  return hasSubPages(area) ? SUBPAGES[area] : [];
}

/** The address of a sub-page; the default one is the address of the area. */
export function subPageHref(area: string, slug: string): string {
  return slug ? `/network/${area}/${slug}` : `/network/${area}`;
}

/** True when `slug` names a sub-page of the area ("" is the default one and always valid for an area with sub-pages). */
export function isSubPage(area: string, slug: string | undefined | null): boolean {
  return subPagesOf(area).some((p) => p.slug === (slug ?? ""));
}

/** The sub-page that is current for a path segment (undefined slug = the default; unknown slug = null). */
export function currentSubPage(area: string, slug: string | undefined | null): SubPage | null {
  return subPagesOf(area).find((p) => p.slug === (slug ?? "")) ?? null;
}

/** The "All firewalls" page works without a firewall of its own (no firewall picker, nothing is read from one firewall). */
export function isFleetPage(area: string, slug: string | undefined | null): boolean {
  return area === "dns" && slug === "fleet";
}

// An anchor "#dns-<id>" never was written by the app; a bookmark made by hand may still carry it. It leads to the sub-page that shows the card now.
export const ANCHOR_SUBPAGE: Readonly<Record<string, string>> = {
  "dns-entries": "", "dns-aliases": "", "dns-csv": "",
  "dns-forwards": "forwards", "dns-dot": "forwards", "dns-dnsmasq-domains": "forwards",
  "dns-acls": "access", "dns-acl-edit": "access", "dns-blocklists": "access", "dns-dnsbl-edit": "access",
  "dns-settings": "settings", "dns-settings-edit": "settings", "dns-core": "settings",
  "dns-diagnose": "diagnostics", "dns-live-diag": "diagnostics", "dns-usage": "diagnostics",
  "dns-fleet": "fleet", "dns-consistency": "fleet", "dns-records": "fleet",
};

/** The sub-page of an anchor (hash with or without "#"), or null for an unknown anchor. */
export function anchorSubPage(hash: string): string | null {
  const id = hash.replace(/^#/, "");
  return Object.prototype.hasOwnProperty.call(ANCHOR_SUBPAGE, id) ? ANCHOR_SUBPAGE[id] : null;
}

// The cards of Netzwerk › DHCP (the data-testid of each) and the sub-page that shows it. DHCP never had anchors (#...), so this table is not used for redirects; it is the
// list that the test "every card exactly once, at most six per page" is written against. A new card is placed here on purpose.
export const DHCP_CARD_SUBPAGE: Readonly<Record<string, string>> = {
  "dhcp-checks": "", "dhcp-migration-card": "", "dhcp-pool-usage": "", "dhcp-leases": "",
  "dhcp-dnsmasq-hosts": "assignments", "dhcp-dnsmasq-ranges": "assignments", "dhcp-kea-subnets": "assignments", "dhcp-kea-reservations": "assignments", "dhcp-isc": "assignments", "dhcp-csv": "assignments",
  "dhcp-kea-settings": "service", "dhcp-options": "service", "dhcp-relay": "service", "dhcp-kea-ctrl-agent": "service", "dhcp-kea-ddns": "service", "dhcp-more": "service",
  "dhcp-kea-ha": "ha", "dhcp-kea-peers": "ha",
};

/** The sub-page of Netzwerk › DHCP that shows the object a check points at (the "Show" of the checks): every table row is on Assignments, a Kea option on Service. */
export function checkRefSubpage(kind: string): string {
  return kind === "kea_option" ? "service" : "assignments";
}

function normalize(search: string, hash: string): { query: string; frag: string } {
  const s = search.replace(/^\?/, "");
  const h = hash.replace(/^#/, "");
  return { query: s ? `?${s}` : "", frag: h ? `#${h}` : "" };
}

/**
 * Where an address that does not match its page must go (router.replace), or null when it is right as it is.
 *  - an unknown sub-page (or any sub-page of an area that has none) goes to the area;
 *  - the security view's "Fix in OPNexus" (?fix=<known finding>) goes to Settings, where its dialog opens;
 *  - an old anchor (#dns-forwards) goes to the sub-page that holds the card now.
 * The query and the hash always stay (the global search's ?host= and ?q=, the fix id).
 */
export function legacyTarget(area: string, slug: string | undefined | null, search: string, hash: string): string | null {
  const { query, frag } = normalize(search, hash);
  if (!hasSubPages(area)) return slug ? `/network/${area}${query}${frag}` : null;
  if (slug && !isSubPage(area, slug)) return `/network/${area}${query}${frag}`;
  const params = new URLSearchParams(query);
  const here = slug ?? "";
  if (area === "dns" && here !== "fleet" && securityFix(params.get("fix") ?? "") && here !== "settings") {
    return `${subPageHref(area, "settings")}${query}${frag}`;
  }
  const wanted = area === "dns" ? anchorSubPage(frag) : null;      // only the DNS cards ever had anchors
  if (wanted !== null && wanted !== here) return `${subPageHref(area, wanted)}${query}${frag}`;
  return null;
}

/** Where a row of the comparison (NetworkCompare) leads: the page that shows the category. `tab` is the area the page of the category lives on. */
export function compareHref(category: string, tab: string): string {
  return subPageHref(tab, Object.prototype.hasOwnProperty.call(COMPARE_SUBPAGE, category) ? COMPARE_SUBPAGE[category] : "");
}
const COMPARE_SUBPAGE: Readonly<Record<string, string>> = {
  dns_forwards: "forwards",
  dhcp_hosts: "assignments", kea_subnets: "assignments", kea_reservations: "assignments", dhcp_ranges: "assignments",
  dhcp_service: "service", kea_ha: "ha",
};

/** i18n key of the name of the sub-page for a path ("/network/dns/settings"), or null when the path is not a page with sub-pages. */
export function subPageTitleKey(pathname: string | null | undefined): string | null {
  const m = /^\/network\/([^/]+)(?:\/([^/]+))?\/?$/.exec(pathname ?? "");
  if (!m || !hasSubPages(m[1])) return null;
  return currentSubPage(m[1], m[2])?.labelKey ?? null;
}
