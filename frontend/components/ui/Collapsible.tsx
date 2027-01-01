"use client";

import { ChevronDown, ChevronRight } from "lucide-react";
import { ReactNode, useEffect, useId, useState } from "react";
import { Badge } from "@/components/ui/Badge";

/**
 * Section that starts closed so long lists (hundreds of live firewall rules)
 * don't push everything else off the page. The count shows what is inside
 * without opening it.
 */
export function Collapsible({
  id,
  title,
  count,
  defaultOpen = false,
  className,
  children,
}: {
  /** Anchor of the section: a link ending in #<id> (a security finding) finds it opened. */
  id?: string;
  title: string;
  count?: number | null;
  defaultOpen?: boolean;
  className?: string;
  children: ReactNode;
}) {
  const [open, setOpen] = useState(() => defaultOpen || (!!id && typeof window !== "undefined" && window.location.hash === `#${id}`));
  const panelId = useId();
  // A link from another page (Next sets the address after the first render): open and show the section it names.
  useEffect(() => {
    if (!id || window.location.hash !== `#${id}`) return;
    setOpen(true);
    document.getElementById(id)?.scrollIntoView?.();
  }, [id]);
  return (
    <section id={id} className={className}>
      <button
        type="button"
        aria-expanded={open}
        aria-controls={panelId}
        onClick={() => setOpen((value) => !value)}
        className="mb-3 flex w-full items-center gap-2 rounded-lg text-left text-lg font-semibold text-slate-900 hover:text-brand-600 focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand-500"
      >
        {open ? <ChevronDown size={18} aria-hidden="true" /> : <ChevronRight size={18} aria-hidden="true" />}
        {title}
        {count != null && <Badge tone="neutral">{count.toLocaleString()}</Badge>}
      </button>
      {open && <div id={panelId}>{children}</div>}
    </section>
  );
}
