"use client";

import { useLanguage } from "@/components/LanguageProvider";
import { Input } from "@/components/ui/Field";
import { translate } from "@/lib/i18n";
import { SETTINGS_GROUPS, settingsHintKey, settingsHref, settingsLabelKey, visibleSettingsPages } from "@/lib/settingsPages";
import { usePermissions } from "@/lib/usePermissions";
import { useReadOnly } from "@/lib/useReadOnly";
import { ChevronRight } from "lucide-react";
import Link from "next/link";
import { useState } from "react";

const LANGUAGES = ["de", "en"] as const;   // the search finds a page by its name in either language

/** The start page of the settings: every page in four groups, with a search over their names (both languages) and the words people use for them. */
export function SettingsOverview() {
  const { t } = useLanguage();
  const held = usePermissions();
  const readOnly = useReadOnly();
  const [search, setSearch] = useState("");
  const words = search.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const pages = visibleSettingsPages(held).filter((p) => {
    if (words.length === 0) return true;
    const text = [t(settingsLabelKey(p.slug)), ...LANGUAGES.map((l) => translate(l, settingsLabelKey(p.slug))), ...p.keywords].join(" ").toLowerCase();
    return words.every((w) => text.includes(w));
  });

  return (
    <div className="space-y-5">
      <Input type="search" aria-label={t("settings.search")} placeholder={t("settings.search")} value={search} onChange={(e) => setSearch(e.target.value)} />
      {pages.length === 0 && <p className="text-sm text-slate-500">{t("settings.noMatch")}</p>}
      {SETTINGS_GROUPS.map((group) => {
        const own = pages.filter((p) => p.group === group);
        if (own.length === 0) return null;
        return (
          <section key={group} aria-labelledby={`settings-group-${group}`}>
            <h2 id={`settings-group-${group}`} className="mb-2 text-sm font-semibold uppercase tracking-wide text-slate-500">{t(`settings.group.${group}`)}</h2>
            <ul className="divide-y divide-slate-100 rounded-xl border border-slate-200 bg-white">
              {own.map((p) => (
                <li key={p.slug}>
                  <Link href={settingsHref(p.slug)} className="flex items-center gap-3 px-4 py-3 hover:bg-slate-50 [@media(pointer:coarse)]:min-h-11">
                    <span className="min-w-0 flex-1">
                      <span className="block text-sm font-medium text-slate-900">{t(settingsLabelKey(p.slug))}</span>
                      <span className="block text-sm text-slate-500">{t(settingsHintKey(p.slug))}</span>
                    </span>
                    <ChevronRight size={16} aria-hidden="true" className="shrink-0 text-slate-400" />
                  </Link>
                </li>
              ))}
            </ul>
          </section>
        );
      })}
      <p className="flex flex-wrap gap-x-4 gap-y-1 text-sm">
        {!readOnly && <Link href="/setup" className="touch-link text-sky-700 hover:underline">{t("settings.setup.open")}</Link>}
        <Link href="/about" className="touch-link text-sky-700 hover:underline">{t("settings.about")}</Link>
      </p>
    </div>
  );
}
