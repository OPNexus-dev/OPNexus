"use client";

import { useMemo, useState } from "react";
import { InfoTip } from "@/components/ui/Tooltip";
import { Input } from "@/components/ui/Field";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { useLanguage } from "@/components/LanguageProvider";
import { cssColor, toggleCategory } from "@/lib/categoryAssign";
import type { FirewallCategory } from "@/lib/api";

const SEARCH_FROM = 12;

/**
 * The category field of the rule and the alias editor (1.47, B-1b). `value === null`: OPNexus does not manage the categories of this object (the firewall keeps its own);
 * a list: exactly these. Without the right to change policies the whole field is locked, with the reason as a tooltip.
 */
export function CategoryPicker({ value, onChange, categories, failed, kind }: {
  value: string[] | null; onChange: (next: string[] | null) => void; categories: FirewallCategory[] | null; failed?: boolean; kind: "rule" | "alias";
}) {
  const { t } = useLanguage();
  const missing = useMissingPermission("policy.write");
  const [search, setSearch] = useState("");
  const managed = value !== null;
  const shown = useMemo(() => (categories ?? []).filter((c) => c.name.toLowerCase().includes(search.trim().toLowerCase())), [categories, search]);
  const gone = (value ?? []).filter((id) => !(categories ?? []).some((c) => c.id === id));   // assigned, but no longer there: dropped on the next save
  return (
    <div className="space-y-2" data-testid="category-picker">
      <div className="flex items-center gap-1 text-sm font-medium text-slate-700">
        {t("categoryAssign.label")}
        <InfoTip text={t(kind === "rule" ? "categoryAssign.hintRule" : "categoryAssign.hintAlias")} size={13} />
      </div>
      <PermissionLock missing={missing} text={t("categoryAssign.lockWrite")}>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={managed} disabled={!!missing} onChange={(e) => onChange(e.target.checked ? [] : null)} />
          {t("categoryAssign.manage")}
          <InfoTip text={t("categoryAssign.manageHint")} size={13} />
        </label>
      </PermissionLock>
      {managed && (
        <div className="space-y-2 rounded-lg border border-slate-200 p-3">
          {failed && <p role="alert" className="text-sm text-red-600">{t("categoryAssign.loadFailed")}</p>}
          {!failed && categories !== null && categories.length === 0 && <p className="text-sm text-slate-500">{t("categoryAssign.none")}</p>}
          {categories !== null && categories.length > SEARCH_FROM && (
            <Input aria-label={t("categoryAssign.search")} placeholder={t("categoryAssign.search")} value={search} onChange={(e) => setSearch(e.target.value)} />
          )}
          <div className="max-h-48 space-y-1 overflow-y-auto">
            {shown.map((c) => (
              <label key={c.id} className="flex items-center gap-2 text-sm">
                <input type="checkbox" disabled={!!missing} checked={(value ?? []).includes(c.id)} onChange={() => onChange(toggleCategory(value ?? [], c.id))} />
                <span aria-hidden="true" className="inline-block h-3.5 w-3.5 shrink-0 rounded-full border border-slate-300" style={{ backgroundColor: cssColor(c.color) ?? "transparent" }} />
                {c.name}
              </label>
            ))}
          </div>
          {gone.length > 0 && <p className="text-xs text-amber-700">{t("categoryAssign.gone", { count: gone.length })}</p>}
          {value !== null && value.length === 0 && categories !== null && categories.length > 0 && <p className="text-xs text-slate-500">{t("categoryAssign.emptyMeans")}</p>}
        </div>
      )}
    </div>
  );
}
