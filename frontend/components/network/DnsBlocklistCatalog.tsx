"use client";

// The catalog of well-known blocklists (1.47 B-7): a choice inside the dialog of a blocklist policy, next to the field "Blocklist addresses".
// It only helps to pick addresses: they are written into the field as if typed, and the change goes through the same checks, the preview and the approval.
// The catalog holds addresses, a short text and the license of each list, never a list.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Input } from "@/components/ui/Field";
import { api } from "@/lib/api";
import { addCatalogUrls, DnsBlocklistCatalogEntry, listEntries } from "@/lib/dns";
import { BookOpen, ExternalLink } from "lucide-react";
import { useEffect, useId, useState } from "react";

/** The entries whose name or description contains every word of the query (any case). */
export function filterCatalog(entries: DnsBlocklistCatalogEntry[], query: string, language: "en" | "de"): DnsBlocklistCatalogEntry[] {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  return entries.filter((e) => {
    const hay = `${e.name} ${e.description[language]} ${e.license}`.toLowerCase();
    return words.every((w) => hay.includes(w));
  });
}

export function DnsBlocklistCatalog({ value, onChange, disabled }: { value: string; onChange: (next: string) => void; disabled?: boolean }) {
  const { t, language } = useLanguage();
  const panelId = useId();
  const [open, setOpen] = useState(false);
  const [entries, setEntries] = useState<DnsBlocklistCatalogEntry[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [query, setQuery] = useState("");
  const [picked, setPicked] = useState<string[]>([]);

  useEffect(() => {
    if (!open || entries) return;
    let alive = true;
    api.getDnsBlocklistCatalog().then((rows) => alive && setEntries(rows)).catch(() => alive && setFailed(true));
    return () => { alive = false; };
  }, [open, entries]);

  const lang = language === "de" ? "de" : "en";
  const have = listEntries(value);
  const shown = entries ? filterCatalog(entries, query, lang) : [];
  const chosen = picked.filter((url) => !have.includes(url));

  function toggle(url: string, on: boolean) {
    setPicked((p) => (on ? [...p.filter((u) => u !== url), url] : p.filter((u) => u !== url)));
  }

  function add() {
    onChange(addCatalogUrls(value, chosen));
    setPicked([]);
  }

  return (
    <div className="mt-2" data-testid="dnsbl-catalog">
      <Button type="button" variant="outline" disabled={disabled} aria-expanded={open} aria-controls={panelId} onClick={() => setOpen((o) => !o)}>
        <BookOpen size={16} aria-hidden="true" />
        {open ? t("network.dns.catalog.close") : t("network.dns.catalog.open")}
      </Button>
      {open && (
        <div id={panelId} className="mt-2 space-y-3 rounded-lg border border-slate-200 bg-slate-50 p-3">
          <p className="text-xs text-slate-600">{t("network.dns.catalog.intro")}</p>
          {failed ? (
            <p role="alert" className="text-sm text-red-600">{t("network.dns.catalog.loadFailed")}</p>
          ) : !entries ? (
            <p className="text-sm text-slate-500">{t("network.dns.catalog.loading")}</p>
          ) : (
            <>
              <Input type="search" aria-label={t("network.dns.catalog.search")} placeholder={t("network.dns.catalog.searchPlaceholder")} value={query} onChange={(e) => setQuery(e.target.value)} />
              {shown.length === 0 ? (
                <p className="text-sm text-slate-500">{t("network.dns.catalog.noMatch")}</p>
              ) : (
                <ul aria-label={t("network.dns.catalog.listLabel")} className="max-h-72 space-y-2 overflow-y-auto">
                  {shown.map((e) => {
                    const already = have.includes(e.url);
                    return (
                      <li key={e.id} className="rounded-md border border-slate-200 bg-white p-2" data-testid={`catalog-${e.id}`}>
                        <label className="flex items-start gap-2 text-sm">
                          <input type="checkbox" className="mt-1" checked={already || picked.includes(e.url)} disabled={already} onChange={(ev) => toggle(e.url, ev.target.checked)} />
                          <span className="min-w-0">
                            <span className="font-medium text-slate-900">{e.name}</span>
                            {already && <Badge tone="neutral" className="ml-2">{t("network.dns.catalog.chosen")}</Badge>}
                            <span className="block text-slate-600">{e.description[lang]}</span>
                          </span>
                        </label>
                        <p className="ml-6 mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-600">
                          <span>{t("network.dns.catalog.license", { license: e.license })}</span>
                          <a href={e.license_url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-brand-700 underline">{t("network.dns.catalog.licenseLink")}<ExternalLink size={12} aria-hidden="true" /></a>
                          <a href={e.source_url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-brand-700 underline">{t("network.dns.catalog.sourceLink")}<ExternalLink size={12} aria-hidden="true" /></a>
                          {e.license_check && <Badge tone="warning">{t("network.dns.catalog.checkLicense")}</Badge>}
                        </p>
                        {e.license_check && e.note && <p className="ml-6 mt-1 text-xs text-amber-800">{e.note[lang]}</p>}
                      </li>
                    );
                  })}
                </ul>
              )}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-xs text-slate-600" aria-live="polite">{t("network.dns.catalog.selected", { count: chosen.length })}</p>
                <Button type="button" disabled={chosen.length === 0} onClick={add}>
                  {chosen.length === 0 ? t("network.dns.catalog.addNone") : t("network.dns.catalog.add", { count: chosen.length })}
                </Button>
              </div>
              <p className="text-xs text-slate-500">{t("network.dns.catalog.hint")}</p>
            </>
          )}
        </div>
      )}
    </div>
  );
}
