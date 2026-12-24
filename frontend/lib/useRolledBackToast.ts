"use client";

import { useEffect, useRef } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { useToast } from "@/components/ui/Toast";
import { pendingRules, rolledBackRules, type PendingRules, type WithDeployments } from "@/lib/rollbackNotice";

/**
 * The warning toast "... was not confirmed in time and has been rolled back automatically on: <firewalls>." for every page that lists objects with a roll-out
 * per firewall (rules, aliases, categories, NAT). The page polls its list while something waits for the confirmation; when a firewall that was "pending" in the
 * last list is gone from "pending" without a confirmation (its row is gone, or "reverted"), the object has been taken back by the server: say so once.
 * `nameOf` gives the name the person knows the object by. Nothing is said for the first list, for a confirmed roll-out or for an object that was deleted meanwhile.
 */
export function useRolledBackToast<T extends WithDeployments>(items: T[] | null | undefined, nameOf: (item: T) => string) {
  const toast = useToast();
  const { t } = useLanguage();
  const before = useRef<PendingRules>(new Map());
  useEffect(() => {
    if (!items) return;
    for (const r of rolledBackRules(before.current, items)) toast.show(t("rules.autoRolledBack", { name: r.description, hosts: r.hosts.join(", ") }), "danger", 15000);
    before.current = pendingRules(items, nameOf);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [items]);
}
