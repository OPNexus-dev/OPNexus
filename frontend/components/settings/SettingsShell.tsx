"use client";

import { useLanguage } from "@/components/LanguageProvider";
import { PageHeader } from "@/components/ui/PageHeader";
import { DOCS_PAGES, docsUrl } from "@/lib/docs";
import { SETTINGS_GROUPS, settingsHintKey, settingsHref, settingsLabelKey, settingsPage, visibleSettingsPages } from "@/lib/settingsPages";
import { usePermissions } from "@/lib/usePermissions";
import clsx from "clsx";
import { BookOpen } from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { ReactNode, useEffect } from "react";

/**
 * The frame of the settings: the head of the page, on wide screens the list of all pages beside it, and one page as content. On a phone the overview
 * (/settings) is the menu and every page leads back to it.
 */
export function SettingsShell({ children }: { children: ReactNode }) {
  const { t, language } = useLanguage();
  const pathname = usePathname();
  const router = useRouter();
  const held = usePermissions();
  const pages = visibleSettingsPages(held);
  const slug = pathname?.startsWith("/settings/") ? pathname.slice("/settings/".length) : null;
  const current = settingsPage(slug);
  // An unknown page, or one this account is not offered: back to the overview.
  const gone = slug !== null && (current === null || (held.loaded && !pages.some((p) => p.slug === current.slug)));
  useEffect(() => { if (gone) router.replace("/settings"); }, [gone, router]);
  if (gone) return null;

  return (
    <div className="max-w-6xl">
      <PageHeader
        title={current ? t(settingsLabelKey(current.slug)) : t("settings.title")}
        info={current ? t(settingsHintKey(current.slug)) : undefined}
        back={current ? { href: "/settings", label: t("settings.title") } : undefined}
        actions={<a href={docsUrl(language, DOCS_PAGES.settings)} target="_blank" rel="noopener noreferrer" className="touch-link inline-flex items-center gap-1.5 text-sm text-sky-700 hover:underline"><BookOpen size={14} aria-hidden="true" />{t("nav.docsSettings")}</a>}
      />
      <div className="lg:grid lg:grid-cols-[14rem_minmax(0,1fr)] lg:gap-8">
        <nav aria-label={t("settings.pagesLabel")} className="hidden lg:block">
          {SETTINGS_GROUPS.map((group) => (
            <div key={group} className="mb-4">
              <p className="px-3 pb-1 text-xs font-semibold uppercase tracking-wide text-slate-400">{t(`settings.group.${group}`)}</p>
              <ul>
                {pages.filter((p) => p.group === group).map((p) => (
                  <li key={p.slug}>
                    <Link href={settingsHref(p.slug)} aria-current={current?.slug === p.slug ? "page" : undefined}
                      className={clsx("block rounded-lg px-3 py-1.5 text-sm font-medium transition-colors", current?.slug === p.slug ? "bg-brand-50 text-brand-600" : "text-slate-600 hover:bg-slate-100 hover:text-slate-900")}>
                      {t(settingsLabelKey(p.slug))}
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>
        <div className="min-w-0 max-w-3xl space-y-6">{children}</div>
      </div>
    </div>
  );
}
