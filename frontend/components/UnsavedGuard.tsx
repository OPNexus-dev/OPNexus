"use client";

import { useRouter } from "next/navigation";
import { useCallback, useEffect } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { ConfirmFn, useOptionalConfirm } from "@/components/ui/Confirm";
import { discardUnsaved, hasUnsaved } from "@/lib/unsavedGuard";

/** Asks "Discard your changes?" and answers with what the person chose (true: throw the input away). */
export function useDiscardConfirm(): () => Promise<boolean> {
  return useAskDiscard(useOptionalConfirm());
}

function useAskDiscard(confirmAction: ConfirmFn | null): () => Promise<boolean> {
  const { t } = useLanguage();
  return useCallback(
    () => (confirmAction ? confirmAction(`${t("common.discardTitle")} ${t("common.discardLeave")}`, { danger: true, confirmLabel: t("common.discard") }) : Promise.resolve(true)),
    [confirmAction, t],
  );
}

/**
 * Mounted once (AuthGate): a click on a link to another page of the app while a form holds unsaved input asks first (U3b B5). The click is stopped before the
 * router sees it and repeated through the router after "Discard". Links to other sites, links opened in a new tab and jumps within the page are left alone
 * (the browser asks for a reload or a closed tab itself, see `useUnsavedGuard`).
 */
export function UnsavedLinkGuard() {
  const router = useRouter();
  const askDiscard = useAskDiscard(useOptionalConfirm());

  useEffect(() => {
    const onClick = (event: MouseEvent) => {
      if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || !hasUnsaved()) return;
      const link = (event.target instanceof Element ? event.target.closest("a[href]") : null) as HTMLAnchorElement | null;
      if (!link || (link.target && link.target !== "_self") || link.hasAttribute("download")) return;
      const url = new URL(link.href, window.location.href);
      if (url.origin !== window.location.origin) return;
      if (url.pathname === window.location.pathname && url.search === window.location.search) return;
      event.preventDefault();
      event.stopPropagation();
      void askDiscard().then((discard) => {
        if (!discard) return;
        discardUnsaved(url.pathname === window.location.pathname);          // the same page with another query: its forms stay mounted, they are reset
        router.push(`${url.pathname}${url.search}${url.hash}`);
      });
    };
    document.addEventListener("click", onClick, true);
    return () => document.removeEventListener("click", onClick, true);
  }, [askDiscard, router]);

  return null;
}
