"use client";

import { ReactNode, useEffect } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { Logo } from "@/components/Logo";
import { APP_VERSION } from "@/lib/version";

/**
 * A report is printed on white paper whatever theme the screen uses: the page switches to the light theme while the print dialog is open and puts the theme back
 * afterwards. One hook for every print view (the change report, the security report, the rule recertification and the baseline deviation; 1.47, A-8).
 */
export function usePrintLight(): void {
  useEffect(() => {
    const root = document.documentElement;
    let previous = root.dataset.theme;
    const before = () => { previous = root.dataset.theme; root.dataset.theme = "light"; };
    const after = () => { if (previous === undefined) delete root.dataset.theme; else root.dataset.theme = previous; };
    window.addEventListener("beforeprint", before);
    window.addEventListener("afterprint", after);
    return () => { window.removeEventListener("beforeprint", before); window.removeEventListener("afterprint", after); after(); };
  }, []);
}

/** The OPNexus logo at the top of a printed page (hidden on the screen, where the menu already shows it). The colours are kept on paper and in a PDF. */
export function PrintLogo() {
  return <Logo className="mb-3 hidden h-8 w-auto print:block [print-color-adjust:exact] [-webkit-print-color-adjust:exact]" />;
}

/**
 * The head of a printed report (hidden on the screen): the title, what it covers and when it was made, so the paper stands on its own. `asked` is the moment the data
 * was asked for; it does not move while the page stays open. The rest of the print rules (page margin, repeated table head, rows that are not split) are in `globals.css`
 * under `.print-sheet`.
 */
export function PrintHeader({ title, scope, asked }: { title: string; scope?: ReactNode; asked: Date }) {
  const { t, locale } = useLanguage();
  return (
    <div className="mb-4 hidden print:block">
      <PrintLogo />
      <h1 className="text-2xl font-semibold text-slate-900">{title}</h1>
      {scope && <p className="text-sm text-slate-900">{scope}</p>}
      <p className="text-sm text-slate-600">{t("reports.print.generated", { when: asked.toLocaleString(locale), version: APP_VERSION })}</p>
    </div>
  );
}
