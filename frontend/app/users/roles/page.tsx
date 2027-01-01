"use client";

import { AreaNav } from "@/components/AreaNav";
import { useLanguage } from "@/components/LanguageProvider";
import { RolesSection } from "@/components/RolesSection";
import { PageHeader } from "@/components/ui/PageHeader";

/** Users & roles › Roles: the roles there are and the permissions each one holds (before 1.48 a card of the settings). */
export default function RolesPage() {
  const { t } = useLanguage();
  return (
    <div>
      <PageHeader title={t("accessRoles.title")} info={t("accessRoles.intro")} tabs={<AreaNav area="users" active="roles" />} />
      <RolesSection headless />
    </div>
  );
}
