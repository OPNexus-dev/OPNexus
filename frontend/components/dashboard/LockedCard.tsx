"use client";

import { Lock, Network } from "lucide-react";
import Link from "next/link";
import { useLanguage } from "@/components/LanguageProvider";
import { permissionLabel, permissionList } from "@/lib/permissionLabel";
import { usePermissions } from "@/lib/usePermissions";

const BUILTIN_ROLES = ["admin", "operator", "read_only"];

/** The sentences of a locked card or tile: what is missing in plain words, who can change it, and for a custom role where it is managed. */
function useLockText(permissions: readonly string[]) {
  const { t } = useLanguage();
  const held = usePermissions();
  const names = permissions.map((p) => permissionLabel(t, p));
  const what = permissions.length === 1
    ? t("dashboard.locked.one", { permission: names[0] })
    : t("dashboard.locked.any", { permissions: permissionList(t, permissions) });
  // A custom role is named by the name it was given ("U3b Viewer"), not by its key ("u3b-viewer"); the right is named in words, the key stays off the screen.
  const customRole = held.role && !BUILTIN_ROLES.includes(held.role) ? (held.roleName || held.role) : null;
  return { t, what, names, customRole, mayManageRoles: held.permissions.has("roles.manage") };
}

/**
 * A card the account may not see (1.47, A-15): instead of disappearing it shows a lock, what is missing in plain words (and by name, for the person who
 * has to find it in the role editor) and who can change it. Nothing is asked from the server for it: this component has no data hook, and the server
 * sends no data for a missing right anyway. Text and group label, never only an icon or a color; the dashed line says "not here" without color.
 */
export function LockedCard({ title, icon: Icon, permissions }: { title: string; icon: typeof Network; permissions: readonly string[] }) {
  const { t, what, names, customRole, mayManageRoles } = useLockText(permissions);
  const aria = permissions.length === 1
    ? t("dashboard.locked.aria", { card: title, permission: names[0] })
    : t("dashboard.locked.ariaAny", { card: title, permissions: names.join(", ") });
  return (
    <div role="group" aria-label={aria} data-locked-card className="min-w-0 rounded-2xl border border-dashed border-slate-300 bg-white p-4">
      <h2 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wide text-slate-500">
        <Icon size={16} aria-hidden="true" />
        <span className="min-w-0">{title}</span>
        <Lock size={14} aria-hidden="true" className="shrink-0 text-slate-500" />
      </h2>
      <p className="mt-2 text-sm text-slate-600">
        {what}
      </p>
      <p className="mt-1 text-xs text-slate-600">
        {customRole ? t("dashboard.locked.customRole", { role: customRole }) : t("dashboard.locked.ask")}
        {customRole && mayManageRoles && <> <Link href="/settings#roles" className="touch-link text-sky-700 hover:underline">{t("dashboard.locked.rolesLink")}</Link></>}
      </p>
    </div>
  );
}

/** The same for a tile of the top row: small, with the right named in one line. */
export function LockedTile({ title, permissions }: { title: string; permissions: readonly string[] }) {
  const { t, names } = useLockText(permissions);
  const aria = permissions.length === 1
    ? t("dashboard.locked.aria", { card: title, permission: names[0] })
    : t("dashboard.locked.ariaAny", { card: title, permissions: names.join(", ") });
  return (
    <div role="group" aria-label={aria} data-locked-tile className="flex h-full items-center gap-3 rounded-2xl border border-dashed border-slate-300 bg-white p-3 sm:p-4">
      <Lock size={18} aria-hidden="true" className="shrink-0 text-slate-500" />
      <span className="min-w-0 break-words">
        <span className="block text-xs font-medium text-slate-700">{title}</span>
        <span className="block text-xs text-slate-600">{t("dashboard.locked.tile", { permission: names.join(", ") })}</span>
      </span>
    </div>
  );
}
