"use client";

// Guarded Change: the head of all its pages and the three places - firewalls, tests, history.
import { ReactNode } from "react";
import { usePathname } from "next/navigation";
import { PageHeader } from "@/components/ui/PageHeader";
import { SubPageNav } from "@/components/ui/SubPageNav";
import { useLanguage } from "@/components/LanguageProvider";
import { useGuardedChangeNav } from "@/lib/guardedChangeNav";
import { GC_SUBPAGES, gcSection } from "@/lib/guardedChangeSubpages";

export default function GuardedChangeLayout({ children }: { children: ReactNode }) {
  const { t } = useLanguage();
  const pathname = usePathname() ?? "";
  const switchState = useGuardedChangeNav();   // switched off: the pages still work (a lock must stay resolvable), they say so
  return <div>
    <PageHeader title={t("guarded_change.title")} info={`${t("guarded_change.subtitle")} ${t("guarded_change.alphaNote")}`}
      tabs={<SubPageNav label={t("guarded_change.sub.label")} active={gcSection(pathname)} items={GC_SUBPAGES.map(p => ({ key: p.key, href: p.href, label: t(p.labelKey) }))} />} />
    {switchState.loaded && !switchState.enabled && <p className="mb-4 rounded-lg border border-slate-200 bg-slate-50 p-3 text-sm text-slate-700">{t("guarded_change.settings.offNotice")}</p>}
    {children}
  </div>;
}
