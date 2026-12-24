"use client";

import { PermissionLockNotice } from "@/components/ui/PermissionLockNotice";
import { useLanguage } from "@/components/LanguageProvider";
import { permissionLabel, permissionList } from "@/lib/permissionLabel";
import { usePermissions } from "@/lib/usePermissions";

/** A settings section and the right its data needs (the right of the GET behind it). `what` is a catalog key (`settings.lock.*`). */
export interface SettingsNeed { permission: string; what: string }

/**
 * Which of the needs the account lacks. Only when the server said what the account holds: while that is unknown (or an older server does not say)
 * nothing is locked and the sections ask the server themselves.
 */
export function useLackedNeeds(needs: readonly SettingsNeed[]): SettingsNeed[] {
  const held = usePermissions();
  return held.loaded && held.known ? needs.filter((n) => !held.permissions.has(n.permission)) : [];
}

/**
 * ONE note for everything in a settings area the account may not read (live test 1.47 U3b B2: a role without the notification right got nine
 * red toasts and a form of invented defaults). The sections are not mounted for it, so nothing is asked from the server and no value is shown
 * that was not read: the note names what is locked and which rights are missing, in words, never by key.
 */
export function SettingsLocks({ needs, className }: { needs: readonly SettingsNeed[]; className?: string }) {
  const { t } = useLanguage();
  const lacked = useLackedNeeds(needs);
  if (lacked.length === 0) return null;
  const permissions = [...new Set(lacked.map((n) => n.permission))];
  const what = lacked.map((n) => t(n.what)).join(", ");
  return (
    <PermissionLockNotice
      permission={permissions.join(", ")}
      permissionName={permissions.length === 1 ? permissionLabel(t, permissions[0]) : permissionList(t, permissions)}
      count={permissions.length}
      what={what}
      className={className}
    />
  );
}
