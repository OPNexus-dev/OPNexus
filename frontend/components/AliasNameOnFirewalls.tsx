"use client";

import { Button } from "@/components/ui/Button";
import { useLanguage } from "@/components/LanguageProvider";
import { api } from "@/lib/api";
import { useEffect, useState } from "react";

/** In the "new alias" form: says when a firewall already holds an alias of this name and offers to take that one over instead. A hint only, a failed check stays silent. */
export function AliasNameOnFirewalls({ name, onAdopt }: { name: string; onAdopt: () => void }) {
  const { t } = useLanguage();
  const [found, setFound] = useState<{ name: string; hosts: string[] } | null>(null);

  useEffect(() => {
    if (!name) return;
    let current = true;
    const timer = setTimeout(() => {
      api
        .aliasOnFirewalls(name)
        .then((rows) => { if (current) setFound({ name, hosts: rows.map((r) => r.host_name) }); })
        .catch(() => { if (current) setFound(null); });
    }, 600);
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [name]);

  if (!found || found.name !== name || found.hosts.length === 0) return null;
  return (
    <div role="status" className="space-y-2 rounded-lg border border-[rgb(var(--tone-warning-border))] bg-[rgb(var(--tone-warning-bg))] p-3 text-sm text-[rgb(var(--tone-warning-text))]">
      <p>{t("aliases.onFirewalls", { name, hosts: found.hosts.join(", ") })}</p>
      <Button type="button" variant="outline" onClick={onAdopt}>
        {t("aliases.adoptInstead")}
      </Button>
    </div>
  );
}
