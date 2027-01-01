"use client";

import { useLanguage } from "@/components/LanguageProvider";
import { SubPageNav } from "@/components/ui/SubPageNav";
import { AreaKey, AreaPage, AREAS } from "@/lib/subpages";

/** The link row of an area that is split into pages (lib/subpages.ts). `hide` leaves out pages whose feature is off. */
export function AreaNav({ area, active, hide, className }: { area: AreaKey; active: string; hide?: readonly string[]; className?: string }) {
  const { t } = useLanguage();
  const pages: readonly AreaPage[] = AREAS[area];
  return <SubPageNav label={t("areaNav.label")} active={active} className={className}
    items={pages.filter((p) => !hide?.includes(p.key)).map((p) => ({ key: p.key, href: p.href, label: t(p.labelKey) }))} />;
}
