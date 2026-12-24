"use client";

import { ReactNode } from "react";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { PermissionLockNotice } from "@/components/ui/PermissionLockNotice";
import { useLanguage } from "@/components/LanguageProvider";
import { permissionLabel } from "@/lib/permissionLabel";
import { usePermissions } from "@/lib/usePermissions";

/**
 * The permission a page's write controls need and the account lacks, or null. For an account the server calls read-only (an older answer without the list of rights)
 * the permission counts as missing as well, so the lock appears there too.
 */
export function useWriteLack(permission: string): string | null {
  const missing = useMissingPermission(permission);
  const held = usePermissions();
  return missing ?? (held.readOnly ? permission : null);
}

/**
 * A write button the account may not use: shown dimmed WITH a lock and the reason in words (“Needs ‘…’. Ask a person with administrator rights.”), the same pattern as the
 * accounts pages (`PermissionLock`). The button itself stays `disabled` (the page does that); this only explains. `permission` is the right the call behind the button needs
 * (docs/HANDBOOK permission table).
 */
export function WriteLock({ permission, children, className }: { permission: string; children: ReactNode; className?: string }) {
  const { t } = useLanguage();
  const lack = useWriteLack(permission);
  return (
    <PermissionLock missing={lack} text={lack ? t("permissionLock.needs", { name: permissionLabel(t, lack) }) : ""} className={className}>
      {children}
    </PermissionLock>
  );
}

/**
 * One line at the top of a page whose controls are all rows and menus (a table with edit and delete): says once WHY they are dimmed and which right is missing.
 * `what` names the area ("Firewalls", "Network settings"). Nothing is shown for an account that holds the right.
 */
export function WriteLockNote({ permission, what, className }: { permission: string; what: string; className?: string }) {
  const { t } = useLanguage();
  const lack = useWriteLack(permission);
  if (!lack) return null;
  return <PermissionLockNotice permission={lack} permissionName={permissionLabel(t, lack)} what={what} className={className ?? "mb-4"} />;
}
