"use client";

import { useState } from "react";

import { Button } from "@/components/ui/Button";
import { isPresentationActive, maskDisplayText } from "@/lib/presentation";
import { APP_VERSION } from "@/lib/version";

/**
 * A page that broke (1.48 S4): what happened in one line, one action (reload, which also fetches the new files after an update),
 * and the technical details only on request, ready to copy into a report. `t` comes from the caller: the outermost error page
 * has no language provider around it.
 */
export function ErrorScreen({ error, t }: { error: Error & { digest?: string }; t: (key: string) => string }) {
  const [copied, setCopied] = useState(false);
  const message = `${error.name}: ${error.message}`;
  const details = [
    `OPNexus ${APP_VERSION}`,
    typeof window === "undefined" ? "" : window.location.pathname,
    isPresentationActive() ? maskDisplayText(message) : message,
    error.digest ? `digest ${error.digest}` : "",
  ].filter(Boolean).join("\n");

  async function copy() {
    try {
      await navigator.clipboard.writeText(details);
      setCopied(true);
    } catch {}      // no clipboard (plain http): the text is on screen and can be selected
  }

  return (
    <div className="mx-auto flex max-w-md flex-col items-center gap-4 px-4 py-20 text-center" role="alert">
      <h1 className="text-lg font-semibold text-slate-900">{t("errorPage.title")}</h1>
      <p className="text-sm text-slate-600">{t("errorPage.text")}</p>
      <div className="flex flex-wrap items-center justify-center gap-3">
        <Button onClick={() => window.location.reload()}>{t("errorPage.reload")}</Button>
        {/* A full load on purpose: a client-side step would keep the broken state. */}
        <a href="/dashboard" className="touch-link text-sm text-sky-700 hover:underline">{t("errorPage.home")}</a>
      </div>
      <details className="w-full text-left text-sm text-slate-600">
        <summary className="cursor-pointer text-center">{t("errorPage.details")}</summary>
        <pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-words rounded-lg border border-slate-200 bg-white p-3 text-xs">{details}</pre>
        <div className="mt-2 text-center">
          <Button variant="outline" onClick={() => void copy()}>{t(copied ? "errorPage.copied" : "errorPage.copy")}</Button>
        </div>
      </details>
    </div>
  );
}
