"use client";

import { useCallback, useEffect, useState } from "react";
import { api, Blocklist } from "@/lib/api";
import { useLanguage } from "@/components/LanguageProvider";
import { SubPageNav } from "@/components/ui/SubPageNav";

/** The block list with its state per firewall; reloads every few seconds while something waits for its confirmation. */
export function useBlocklist() {
  const { errorMessage } = useLanguage();
  const [data, setData] = useState<Blocklist | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(async () => {
    try {
      setData(await api.getBlocklist());
      setError(null);
    } catch (e) {
      setError(errorMessage(e, "blocklist.loadFailed"));
    }
  }, [errorMessage]);
  useEffect(() => { load(); }, [load]);
  const open = !!data && (data.hosts.some((h) => h.status === "pending") || data.rules.some((r) => r.deployments.some((d) => d.status === "pending")));
  useEffect(() => {
    if (!open) return;
    const timer = setInterval(load, 5000);
    return () => clearInterval(timer);
  }, [open, load]);
  return { data, error, load };
}

export function BlocklistNav({ active }: { active: "entries" | "firewalls" }) {
  const { t } = useLanguage();
  return <SubPageNav label={t("blocklist.nav")} active={active} items={[
    { key: "entries", href: "/blocklist", label: t("blocklist.entriesTab") },
    { key: "firewalls", href: "/blocklist/firewalls", label: t("blocklist.firewallsTab") },
  ]} />;
}

/** Firewalls whose table differs from the list (only those the list is meant for and that are switched on). */
export const outOfDate = (data: Blocklist) => data.hosts.filter((h) => h.enabled && (h.status === null || h.missing.length > 0 || h.extra.length > 0) && !(h.status === null && data.entries.length === 0));

export const rulesMissing = (data: Blocklist) => data.hosts.filter((h) => h.enabled && data.rules.some((r) => !r.deployments.some((d) => d.host_id === h.host_id && (d.status === "success" || d.status === "pending"))));
