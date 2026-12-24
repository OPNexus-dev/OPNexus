"use client";

import { Lock } from "lucide-react";
import Link from "next/link";
import { useLanguage } from "@/components/LanguageProvider";
import { permissionLabel } from "@/lib/permissionLabel";

const BUILTIN_ROLES = ["admin", "operator", "read_only"];

/**
 * What a page shows instead of itself when the account lacks the right the page needs (1.47, A-15): the lock, the right in plain words and by name, who can
 * change it and a way back. The page itself is not mounted, so nothing is requested from the server for it (before, the page asked, got a 403 and showed it as a
 * red error). The menu keeps hiding such pages; this is for a bookmark or a link in a mail.
 */
export function PageLocked({ page, permission, role, roleName, held }: { page: string; permission: string; role: string; roleName?: string; held: ReadonlySet<string> }) {
  const { t } = useLanguage();
  const name = permissionLabel(t, permission);
  const customRole = role && !BUILTIN_ROLES.includes(role) ? (roleName || role) : null;
  return (
    <section role="group" aria-label={t("pageLocked.aria", { page, permission: name })} data-page-locked className="mx-auto max-w-xl rounded-2xl border border-dashed border-slate-300 bg-white p-6">
      <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-900">
        <Lock size={20} aria-hidden="true" className="shrink-0 text-slate-500" />
        <span className="min-w-0 break-words">{page}</span>
      </h1>
      <p className="mt-3 text-sm text-slate-700">
        {t("pageLocked.one", { permission: name })}
      </p>
      <p className="mt-2 text-sm text-slate-600">
        {customRole ? t("dashboard.locked.customRole", { role: customRole }) : t("dashboard.locked.ask")}
        {customRole && held.has("roles.manage") && <> <Link href="/settings#roles" className="touch-link text-sky-700 hover:underline">{t("dashboard.locked.rolesLink")}</Link></>}
      </p>
      {held.has("hosts.read") && <p className="mt-4"><Link href="/dashboard" className="touch-link text-sm font-medium text-sky-700 hover:underline">{t("pageLocked.back")}</Link></p>}
    </section>
  );
}
