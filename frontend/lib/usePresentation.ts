"use client";

import { useSyncExternalStore } from "react";
import { isPresentationActive, PRESENTATION_EVENT, PRESENTATION_STORAGE_KEY } from "@/lib/presentation";

function subscribe(callback: () => void): () => void {
  const onStorage = (event: StorageEvent) => { if (event.key === null || event.key === PRESENTATION_STORAGE_KEY) callback(); };
  window.addEventListener(PRESENTATION_EVENT, callback);
  window.addEventListener("storage", onStorage);
  return () => {
    window.removeEventListener(PRESENTATION_EVENT, callback);
    window.removeEventListener("storage", onStorage);
  };
}

/** Is presentation mode on (A11)? The server always renders "off"; the browser's saved choice is read after hydration. */
export function usePresentation(): boolean {
  return useSyncExternalStore(subscribe, isPresentationActive, () => false);
}
