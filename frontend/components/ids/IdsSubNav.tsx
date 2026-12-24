"use client";

import { useLanguage } from "@/components/LanguageProvider";
import { SubPageNav } from "@/components/ui/SubPageNav";

export type IdsPageKey = "overview" | "profiles" | "rollouts";

/** The second level of /ids: a row of links (one address per sub-page), like the sub-pages of Network. */
export function IdsSubNav({ active }: { active: IdsPageKey }) {
  const { t } = useLanguage();
  return (
    <SubPageNav label={t("ids.nav.label")} active={active} items={[
      { key: "overview", href: "/ids", label: t("ids.nav.overview") },
      { key: "profiles", href: "/ids/profiles", label: t("ids.nav.profiles") },
      { key: "rollouts", href: "/ids/rollouts", label: t("ids.nav.rollouts") },
    ]} />
  );
}
