"use client";

// "Install plugin" (1.47, A-14): the plugins the readable firewalls offer (from the cache of the plugin inventory: one read per firewall at most, never one per click),
// searchable, with where each is installed already. Picking one opens the job dialog for the firewalls that do not have it yet.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Input } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { api } from "@/lib/api";
import { PluginCatalogue } from "@/lib/plugins";
import { useEffect, useMemo, useState } from "react";

const SHOWN = 50;

export function CataloguePicker({ hostIds, onPick, onClose }: { hostIds: string[]; onPick: (plugin: string, hostIds: string[]) => void; onClose: () => void }) {
  const { t, errorMessage } = useLanguage();
  const [catalogue, setCatalogue] = useState<PluginCatalogue | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState("");

  useEffect(() => {
    let active = true;
    api.getPluginCatalogue(hostIds)
      .then((c) => { if (active) setCatalogue(c); })
      .catch((e) => { if (active) setError(errorMessage(e, "plugins.jobs.catalogueFailed")); });
    return () => { active = false; };
    // errorMessage changes with the language only; a language switch must not read the firewalls again
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hostIds.join(",")]);

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (catalogue?.plugins ?? []).filter((p) => !q || p.name.toLowerCase().includes(q) || p.comment.toLowerCase().includes(q));
  }, [catalogue, query]);
  const names = new Map((catalogue?.hosts ?? []).map((h) => [h.host_id, h.host_name]));

  return (
    <Modal title={t("plugins.jobs.catalogueTitle")} onClose={onClose} wide>
      <div className="space-y-3" data-testid="plugin-catalogue">
        {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
        {!catalogue && !error && <p className="text-sm text-slate-500">{t("common.loading")}</p>}
        {catalogue && (
          <>
            <Input type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder={t("plugins.matrix.searchPlaceholder")} aria-label={t("plugins.matrix.search")} autoFocus />
            <p className="text-xs text-slate-500">{t("plugins.jobs.catalogueCount", { count: rows.length })}</p>
            <ul className="max-h-[50vh] divide-y divide-slate-100 overflow-y-auto">
              {rows.slice(0, SHOWN).map((p) => {
                const without = Object.entries(p.hosts).filter(([, h]) => !h.installed).map(([id]) => id);
                const withIt = Object.entries(p.hosts).filter(([, h]) => h.installed).map(([id]) => names.get(id) ?? id);
                return (
                  <li key={p.name} className="flex flex-wrap items-center justify-between gap-2 py-2 text-sm">
                    <div className="min-w-0">
                      <span className="font-mono text-xs">{p.name}</span>
                      {p.tier === "3" && <Badge tone="warning" className="ml-2">{t("plugins.jobs.community")}</Badge>}
                      {p.comment && <p className="text-xs text-slate-500 [overflow-wrap:anywhere]">{p.comment}</p>}
                      {withIt.length > 0 && <p className="text-xs text-slate-500">{t("plugins.jobs.installedOn", { hosts: withIt.join(", ") })}</p>}
                    </div>
                    <Button type="button" variant="outline" disabled={without.length === 0} onClick={() => onPick(p.name, without)}>{t("plugins.jobs.pick")}</Button>
                  </li>
                );
              })}
            </ul>
            {rows.length > SHOWN && <p className="text-xs text-slate-500">{t("plugins.jobs.catalogueMore", { count: rows.length - SHOWN })}</p>}
          </>
        )}
        <div className="flex justify-end"><Button type="button" variant="ghost" onClick={onClose}>{t("common.close")}</Button></div>
      </div>
    </Modal>
  );
}
