// The pages of one firewall (DESIGN-IA 1.48, section 4.1): the pure part. The overview is the address of the firewall itself.
export const HOST_PAGES = ["", "policy", "backups", "services", "maintenance", "alarms", "settings"] as const;
export type HostPage = (typeof HOST_PAGES)[number];

export const hostPageHref = (id: string, page: HostPage) => (page ? `/hosts/${id}/${page}` : `/hosts/${id}`);
export const hostPageLabelKey = (page: HostPage) => `hostPages.${page || "overview"}`;

/** The page of a firewall address ("/hosts/h1/backups" -> "backups"); "" for the overview and for anything else. */
export function hostPageOf(pathname: string | null | undefined): HostPage {
  const m = /^\/hosts\/[^/]+\/([a-z]+)$/.exec(pathname ?? "");
  return m && (HOST_PAGES as readonly string[]).includes(m[1]) ? (m[1] as HostPage) : "";
}

/** i18n key of the name of a firewall sub-page (browser title), or null. */
export function hostTitleKey(pathname: string | null | undefined): string | null {
  const page = hostPageOf(pathname);
  return page ? hostPageLabelKey(page) : null;
}
