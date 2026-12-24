// Links to the documentation site (docs.opnexus.dev). German pages live under /de/ with the same paths. Only paths that exist as pages of that site are listed
// here (docs-site/lastmod.json lists them): a few stable ones, so that a link never leads to a missing page.
export const DOCS_BASE = "https://docs.opnexus.dev";

/** The pages a screen may point to with its "?" link (the first path segment of the screen -> the page of the documentation). */
export const DOCS_PAGES: Record<string, string> = {
  settings: "/settings/",
  dashboard: "/monitoring/dashboard/",
  rules: "/rules/",
  audit: "/monitoring/audit/",
  users: "/users-and-roles/user-management/",
  // RV3 (R12): the same targets as the feature index of the documentation build (scripts/build_docs.mjs, FEATURES), which fails when one of them does not exist.
  nat: "/aliases-and-nat/",
  baselines: "/monitoring/baselines/",
  approvals: "/users-and-roles/approvals-four-eyes-since-1-43/",
  accounts: "/network-and-host/firewall-accounts-and-groups-since-1-47/",
  hosts: "/firewalls/adding-a-host/",
  cluster: "/ha-and-carp/",
};

/** The address of a page of the documentation in the language of the interface (`path` starts and ends with a slash; none: the start page). */
export function docsUrl(language: string, path = "/"): string {
  return `${DOCS_BASE}${language === "de" ? "/de" : ""}${path}`;
}

/** The page of the documentation that belongs to the screen at `pathname` (the start page when there is none of its own). */
export function docsPathFor(pathname: string | null | undefined): string {
  const first = (pathname ?? "").split("/").filter(Boolean)[0] ?? "";
  return DOCS_PAGES[first] ?? "/";
}
