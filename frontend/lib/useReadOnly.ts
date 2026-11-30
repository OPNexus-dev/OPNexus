"use client";

import { usePermissions } from "@/lib/usePermissions";

// True once we know the account holds nothing that changes anything (no prepare, deploy or admin permission). Starts false (not
// "loading") deliberately: pages wrap their write controls in <fieldset disabled={readOnly}>, and briefly enabling controls
// that get disabled a moment later is far less confusing than a page that flashes everything disabled-then-enabled for an
// administrator on every load. For a single action use useCan("<permission>") from lib/usePermissions.
export function useReadOnly(): boolean {
  return usePermissions().readOnly;
}

/** Greyed out for whoever lacks the permission the page's write buttons need (a role may hold prepare rights somewhere else and
 *  still not this one). `needs` are all required; the general read-only answer still applies for a server that does not list
 *  permissions. Use this on pages instead of useReadOnly() once it is clear which route table rows the buttons call. */
export function useReadOnlyFor(...needs: string[]): boolean {
  const held = usePermissions();
  return held.readOnly || (held.loaded && held.known && needs.some((p) => !held.permissions.has(p)));
}
