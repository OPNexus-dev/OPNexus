"use client";

import { ReactNode } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { PageHeader } from "@/components/ui/PageHeader";
import { PermissionLockNotice } from "@/components/ui/PermissionLockNotice";
import { SubPageNav } from "@/components/ui/SubPageNav";
import { usePermitted } from "@/lib/usePermissions";

/**
 * The frame of the baseline pages (1.47, A-5): title, the row of sub pages (overview, history) and, for an account that may not read backups, a lock with the
 * reason instead of the content. Nothing is asked of the server while the right is not held.
 */
export function BaselinesFrame({ active, children, back, title, actions }: {
  active?: "overview" | "history"; children: (allowed: boolean) => ReactNode; back?: { href: string; label: string }; title?: ReactNode; actions?: ReactNode;
}) {
  const { t } = useLanguage();
  const mayRead = usePermitted("backups.read");
  return (
    <div className="space-y-4">
      <PageHeader
        title={title ?? t("baselines.title")}
        info={active ? t("baselines.info") : undefined}
        back={back}
        actions={actions}
        tabs={active ? (
          <SubPageNav
            label={t("baselines.subnav.label")}
            active={active}
            items={[
              { key: "overview", href: "/baselines", label: t("baselines.subnav.overview") },
              { key: "history", href: "/baselines/history", label: t("baselines.subnav.history") },
            ]}
          />
        ) : undefined}
      />
      {mayRead === false
        ? <PermissionLockNotice permission="backups.read" permissionName={t("baselines.noPermission.permissionName")} what={t("baselines.noPermission.what")} />
        : children(mayRead === true)}
    </div>
  );
}
