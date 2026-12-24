"use client";

import { useEffect, useState } from "react";

/** A firewall that already holds the object a first deploy would create (RV30, audit 5): `link` = identical, will be linked and not written a second time;
 *  `conflict` = the firewall would refuse the object (named by `code`: exists_live, differs, system_alias, ambiguous). */
export interface FirewallTwin {
  host_id: string;
  host_name: string;
  state: "link" | "conflict";
  code: string | null;
  params: Record<string, unknown>;
}

export const twinOf = (twins: FirewallTwin[], hostId: string) => twins.find((x) => x.host_id === hostId);
export const twinBlocks = (twins: FirewallTwin[]) => twins.some((x) => x.state === "conflict");

/** The key of the badge next to a firewall of a first-deploy review (`review.actions.<key>`): "linked" for an identical twin, "blocked" for a conflict (a "Create new" badge
 *  above a red refusal contradicts it, RV33), else the plain action. */
export function twinActionKey(twins: FirewallTwin[], hostId: string, action: string): string {
  const twin = twinOf(twins, hostId);
  return twin?.state === "link" ? "linked" : twin?.state === "conflict" ? "blocked" : action;
}

/** The colour of the badge next to a firewall of a review (`review.actions.<key>`): a refusal ("blocked") is red like the sentence below it, everything else keeps the link tone (RV35). */
export const reviewActionClass = (key: string): string => (key === "blocked" ? "font-medium text-red-700" : "text-sky-700");

/** Reads the hint next to a preview. A failing read is no hint (the deploy itself refuses a conflict before anything is written). */
export function useFirewallTwins(load: () => Promise<FirewallTwin[]>, key: string, enabled: boolean): FirewallTwin[] {
  const [twins, setTwins] = useState<FirewallTwin[]>([]);
  useEffect(() => {
    let active = true;
    setTwins([]);
    if (!enabled) return;
    (async () => {
      try { const rows = await load(); if (active && Array.isArray(rows)) setTwins(rows); } catch { /* no hint */ }
    })();
    return () => { active = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, enabled]);
  return twins;
}
