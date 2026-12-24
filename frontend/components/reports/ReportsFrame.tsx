"use client";

import { ReactNode } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { PageHeader } from "@/components/ui/PageHeader";
import { PermissionLockNotice } from "@/components/ui/PermissionLockNotice";
import { SubPageNav } from "@/components/ui/SubPageNav";
import { usePermitted } from "@/lib/usePermissions";

export type ReportsPage = "schedules" | "recertification" | "baselines";

/** The right a sub page needs: the schedules their own, the two print views the right of the data they show. */
const RIGHT: Record<ReportsPage, string> = { schedules: "reports.read", recertification: "policy.read", baselines: "backups.read" };

/**
 * The frame of the report pages (1.47, A-8): title, the row of sub pages (schedules, rule recertification, baseline deviation; the change report and the security report
 * keep their own pages) and, for an account that lacks the right of the page, a lock with the reason instead of the content. Nothing is asked of the server while the right is
 * not held. The head and the row of sub pages are not printed.
 */
export function ReportsFrame({ active, children, actions }: { active: ReportsPage; children: (allowed: boolean) => ReactNode; actions?: ReactNode }) {
  const { t } = useLanguage();
  const permitted = usePermitted(RIGHT[active]);
  return (
    <div className="space-y-4">
      <div className="print:hidden">
        <PageHeader
          title={t("reports.title")}
          info={t("reports.info")}
          actions={actions}
          className="mb-0"
          tabs={(
            <SubPageNav
              label={t("reports.subnav.label")}
              active={active}
              items={[
                { key: "schedules", href: "/reports", label: t("reports.subnav.schedules") },
                { key: "recertification", href: "/reports/recertification", label: t("reports.subnav.recertification") },
                { key: "baselines", href: "/reports/baselines", label: t("reports.subnav.baselines") },
              ]}
            />
          )}
        />
      </div>
      {permitted === false
        ? <PermissionLockNotice permission={RIGHT[active]} permissionName={t(`reports.noPermission.${active}.permissionName`)} what={t(`reports.noPermission.${active}.what`)} />
        : children(permitted === true)}
    </div>
  );
}
