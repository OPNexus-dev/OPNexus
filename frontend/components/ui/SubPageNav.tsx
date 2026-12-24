"use client";

import clsx from "clsx";
import Link from "next/link";
import { ReactNode } from "react";
import { ScrollRow } from "@/components/ui/ScrollRow";

export interface SubPageNavItem {
  key: string;
  href: string;
  label: ReactNode;
}

/**
 * Second level of a page that is split into sub-pages (1.47, A-16): a row of LINKS, one address per sub-page. It is a navigation (<nav> with a name,
 * aria-current="page" on the current link), not a tab list: tab roles promise panels on the same page and arrow-key switching, here every step is a
 * page change. The links carry no query (?host= is remembered by the page itself, like the sub-navigation of the menu). Sits in the `tabs` slot of PageHeader.
 */
export function SubPageNav({ label, items, active, hint, className }: { label: string; items: SubPageNavItem[]; active: string; hint?: string; className?: string }) {
  return (
    <ScrollRow activeKey={active} hint={hint}>
      <nav aria-label={label} className={clsx("flex min-w-max grow gap-1 border-b border-slate-200", className)}>
        {items.map((item) => {
          const current = item.key === active;
          return (
            <Link
              key={item.key}
              href={item.href}
              aria-current={current ? "page" : undefined}
              className={clsx(
                "whitespace-nowrap border-b-2 px-3 py-2 text-sm font-medium transition-colors [@media(pointer:coarse)]:min-h-11",
                "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500",
                current ? "border-brand-500 text-brand-600" : "border-transparent text-slate-500 hover:text-slate-700"
              )}
            >
              {item.label}
            </Link>
          );
        })}
      </nav>
    </ScrollRow>
  );
}
