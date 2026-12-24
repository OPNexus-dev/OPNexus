"use client";

import { cssColor, categoryMap } from "@/lib/categoryAssign";
import type { FirewallCategory } from "@/lib/api";

/** Small coloured tags of the categories a rule or alias carries (shown in the lists). Nothing is rendered for an object without categories. */
export function CategoryTags({ ids, categories, className }: { ids?: string[]; categories: Map<string, FirewallCategory> | FirewallCategory[]; className?: string }) {
  const byId = Array.isArray(categories) ? categoryMap(categories) : categories;
  const known = (ids ?? []).map((id) => byId.get(id)).filter((c): c is FirewallCategory => !!c).sort((a, b) => a.name.localeCompare(b.name));
  if (known.length === 0) return null;
  return (
    <span className={`flex flex-wrap gap-1 ${className ?? ""}`} data-testid="category-tags">
      {known.map((c) => (
        <span key={c.id} className="inline-flex items-center gap-1 rounded-full bg-slate-100 px-2 py-0.5 text-xs text-slate-700">
          <span aria-hidden="true" className="inline-block h-2.5 w-2.5 shrink-0 rounded-full border border-slate-300" style={{ backgroundColor: cssColor(c.color) ?? "transparent" }} />
          {c.name}
        </span>
      ))}
    </span>
  );
}
