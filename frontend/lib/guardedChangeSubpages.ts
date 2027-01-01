// Sub-pages of Guarded Change: the pure part (no DOM, no React), so that the addresses and the way old links lead to the
// new ones can be tested. Old links: /guarded-change?host=<id>&op=<id> (deploy dialog, host page) opens the operation;
// /guarded-change?host=<id> stays the overview and shows that firewall first.
export const GC_ROOT = "/guarded-change";

export const GC_SUBPAGES = [
  { key: "firewalls", href: GC_ROOT, labelKey: "guarded_change.sub.firewalls" },
  { key: "tests", href: `${GC_ROOT}/tests`, labelKey: "guarded_change.sub.tests" },
  { key: "history", href: `${GC_ROOT}/history`, labelKey: "guarded_change.sub.history" },
] as const;

/** Which entry of the sub-navigation a path belongs to. */
export function gcSection(pathname: string): "firewalls" | "tests" | "history" {
  if (pathname.startsWith(`${GC_ROOT}/tests`)) return "tests";
  if (pathname.startsWith(`${GC_ROOT}/history`)) return "history";
  return "firewalls";
}

const q = (params: Record<string, string | undefined>) => {
  const search = new URLSearchParams(Object.entries(params).filter((e): e is [string, string] => !!e[1])).toString();
  return search ? `?${search}` : "";
};

export const operationHref = (id: string) => `${GC_ROOT}/history/${id}`;
export const evidenceHref = (id: string) => `${operationHref(id)}/evidence`;
export const historyHref = (hostId?: string) => `${GC_ROOT}/history${q({ host: hostId })}`;
export const setupHref = (hostId: string, step: "install" | "check" = "check") => `${GC_ROOT}/setup/${hostId}/${step}`;
export const newChangeHref = (hostId?: string) => `${GC_ROOT}/new/type${q({ host: hostId })}`;
export const newTestHref = (hostId?: string) => `${GC_ROOT}/tests/new/interface${q({ host: hostId })}`;
export const testHref = (id: string) => `${GC_ROOT}/tests/${id}`;

/** Where an old address of the single page leads, or null when the overview is meant. */
export function legacyGuardedChangeTarget(search: string): string | null {
  const op = new URLSearchParams(search).get("op");
  return op && /^[A-Za-z0-9-]{1,64}$/.test(op) ? operationHref(op) : null;
}
