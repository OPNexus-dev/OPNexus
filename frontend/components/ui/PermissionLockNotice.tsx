"use client";

import clsx from "clsx";
import { Lock } from "lucide-react";
import { useLanguage } from "@/components/LanguageProvider";

/**
 * A block (a card, a table row, a dashboard tile) that the account may not see, shown with a lock and the reason instead of disappearing (1.47, A-15 text
 * rule): what is locked, the permission in plain words and by name, and who can change it. The server sends nothing for it, so there is nothing to hide here;
 * this only explains. Text and `aria-label`, never only a color or an icon. The text comes from the catalog (`permissionLock.notice`).
 *
 * Sits next to `PermissionLock` (a single control with a lock); use this one where a whole area is missing.
 */
export function PermissionLockNotice({ permission, permissionName, what, count = 1, className }: { permission: string; permissionName: string; what: string; count?: number; className?: string }) {
  const { t } = useLanguage();
  // The text names the right in words; the key never reaches the screen (a person who has to ask for a right asks for its name). More than one right (`count`, `permissionName` already lists them): one sentence for all.
  const body = count > 1 ? t("permissionLock.notice.bodyMany", { names: permissionName, count }) : t("permissionLock.notice.body", { name: permissionName });
  return (
    <div role="note" data-permission={permission} aria-label={t("permissionLock.label", { permission: permissionName, text: body })} className={clsx("flex items-start gap-3 rounded-lg border border-slate-200 bg-slate-50 px-4 py-3 text-sm", className)}>
      <Lock size={18} aria-hidden="true" className="mt-0.5 shrink-0 text-slate-500" />
      <div className="min-w-0">
        <p className="font-medium text-slate-700">{t("permissionLock.notice.title", { what })}</p>
        <p className="text-slate-600">{body}</p>
      </div>
    </div>
  );
}
