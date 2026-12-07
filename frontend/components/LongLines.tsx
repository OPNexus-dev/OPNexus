"use client";

import { useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";

/** How many lines of a long list stay visible before "show all" (an alias of 700 hosts must not turn a card or dialog into a wall of text). */
export const LONG_LINES_SHOWN = 8;

/**
 * Multi-line text (alias content, before/after of a review) cut to the first few lines with a count of the hidden ones and a toggle.
 * Short texts are shown unchanged, without any control.
 */
export function LongLines({ text, className, limit = LONG_LINES_SHOWN }: { text: string; className?: string; limit?: number }) {
  const { t } = useLanguage();
  const [open, setOpen] = useState(false);
  const lines = text.split("\n");
  if (lines.length <= limit + 1) return <p className={className}>{text}</p>;
  const hidden = lines.length - limit;
  return (
    <div>
      <p className={className} data-testid="long-lines">{open ? text : lines.slice(0, limit).join("\n")}</p>
      {!open && <p className="text-xs text-slate-400">{t("common.longLines.more", { n: hidden })}</p>}
      <button type="button" className="mt-1 text-xs text-sky-700 underline" aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? t("common.longLines.showFewer") : t("common.longLines.showAll", { n: lines.length })}
      </button>
    </div>
  );
}
