"use client";

import clsx from "clsx";
import { Lock } from "lucide-react";
import { ReactNode } from "react";
import { Tooltip } from "@/components/ui/Tooltip";
import { useLanguage } from "@/components/LanguageProvider";
import { permissionLabel } from "@/lib/permissionLabel";
import { usePermissions } from "@/lib/usePermissions";

/**
 * The permission the account lacks, or null: only when the server said what the account holds and the permission is not in it.
 * (While the answer is unknown nothing is locked: the server decides again on every request.)
 */
export function useMissingPermission(permission: string): string | null {
  const held = usePermissions();
  return held.loaded && held.known && !held.permissions.has(permission) ? permission : null;
}

/**
 * A control the account may not use, shown with the reason (1.47, B-6; A-15 names the missing right in plain words, the same text is the tooltip's).
 *
 * `missing` is the permission that is lacking (null/undefined: the control is shown as it is). `text` says what is missing and who can
 * change it. The wrapper carries a lock icon, an accessible name that names the permission in plain words and a focusable tooltip with the text, so the
 * reason is also there for a disabled button (which swallows pointer and keyboard events itself). Colors follow the theme through the
 * slate classes the dark theme already maps; nothing here is theme-specific.
 */
export function PermissionLock({ missing, text, children, className }: { missing?: string | null; text: string; children: ReactNode; className?: string }) {
  const { t } = useLanguage();
  if (!missing) return <>{children}</>;
  return (
    <Tooltip content={text} focusable className={className}>
      <span role="group" aria-label={t("permissionLock.label", { permission: permissionLabel(t, missing), text })} className={clsx("inline-flex items-center gap-1.5")}>
        {children}
        <Lock size={14} aria-hidden="true" className="shrink-0 text-slate-500" />
      </span>
    </Tooltip>
  );
}
