"use client";

import clsx from "clsx";
import { Presentation } from "lucide-react";
import { useEffect } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { isPresentationShortcut, reloadOnPresentationChange, togglePresentation } from "@/lib/presentation";
import { usePresentation } from "@/lib/usePresentation";

/** The band that stays on screen while presentation mode is on (A11), so nobody forgets that it is on and that nothing can be changed. */
export function PresentationBanner() {
  const { t } = useLanguage();
  const on = usePresentation();
  if (!on) return null;
  return (
    <div
      role="status"
      data-testid="presentation-banner"
      className="sticky top-0 z-40 flex flex-wrap items-center justify-center gap-x-4 gap-y-1 border-b border-[rgb(var(--tone-warning-border))] bg-[rgb(var(--tone-warning-bg))] px-3 py-2 text-center text-sm font-medium text-[rgb(var(--tone-warning-text))] print:hidden"
    >
      <span className="inline-flex items-center gap-2">
        <Presentation size={16} aria-hidden="true" className="shrink-0" />
        <span>{t("presentation.banner")}</span>
      </span>
      <button
        type="button"
        onClick={togglePresentation}
        className="touch-link rounded-md border border-current px-2.5 py-0.5 text-xs font-semibold underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 [@media(pointer:coarse)]:min-h-11"
      >
        {t("presentation.turnOff")}
      </button>
    </div>
  );
}

/** Menu button for presentation mode. `row` is the full-width entry of the phone menu, `icon` the toolbar button. */
export function PresentationToggle({ variant = "icon", className }: { variant?: "icon" | "row"; className?: string }) {
  const { t } = useLanguage();
  const on = usePresentation();
  const label = on ? t("presentation.toggleOff") : t("presentation.toggleOn");
  if (variant === "row") {
    return (
      <button
        type="button"
        aria-pressed={on}
        onClick={togglePresentation}
        className={clsx("mx-3 mt-2 flex min-h-11 items-center gap-2 rounded-lg border px-3 text-left text-sm", on ? "border-[rgb(var(--tone-warning-border))] bg-[rgb(var(--tone-warning-bg))] text-[rgb(var(--tone-warning-text))]" : "border-slate-200 text-slate-500 hover:bg-slate-100", className)}
      >
        <Presentation size={16} aria-hidden="true" />
        <span className="flex-1">{label}</span>
      </button>
    );
  }
  return (
    <button
      type="button"
      aria-pressed={on}
      onClick={togglePresentation}
      title={`${label} (Alt+Shift+P)`}
      aria-label={label}
      aria-keyshortcuts="Alt+Shift+P"
      className={clsx(
        "flex shrink-0 items-center rounded-lg px-2.5 py-1.5 text-sm font-medium transition-colors [@media(pointer:coarse)]:min-h-11",
        on ? "bg-[rgb(var(--tone-warning-bg))] text-[rgb(var(--tone-warning-text))]" : "text-slate-500 hover:bg-slate-100 hover:text-slate-700",
        className
      )}
    >
      <Presentation size={16} aria-hidden="true" />
    </button>
  );
}

/** Alt+Shift+P anywhere in the signed-in app, and the reload when another tab switches the mode. Renders nothing. */
export function PresentationShortcut() {
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (!isPresentationShortcut(event)) return;
      event.preventDefault();
      togglePresentation();
    };
    window.addEventListener("keydown", onKey);
    const stopWatching = reloadOnPresentationChange();      // another tab switched the mode: draw this one again too (P12 N-3)
    return () => {
      window.removeEventListener("keydown", onKey);
      stopWatching();
    };
  }, []);
  return null;
}
