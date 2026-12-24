"use client";

import { useEffect, useId, useSyncExternalStore } from "react";

// Forms that hold input which is not saved yet say so here, so that leaving the page (a menu link, a click on another settings section, a reload or a closed
// tab) can ask "Discard your changes?" first (U3b B5). Dialogs keep their own question (Modal); this is for the forms that sit on the page itself.
// One module-level set: any number of forms may be dirty at once, the page is clean again when the last of them is.
const dirtyForms = new Set<string>();
let listening = false;
// Counts the "discard" decisions. A form that stays mounted with its input still typed in (the link only changed the query of the same page) is registered
// again when the counter moves: its effect depends on it (RV2).
let epoch = 0;
// Counts the discards that leave the person on the SAME page (a link that only changes the query): the forms there stay mounted, so they are mounted anew
// (`AuthGate` uses it as a key) and show what is saved, which is what "Discard" promised (RV3, R8).
let resetEpoch = 0;
const listeners = new Set<() => void>();
const subscribe = (listener: () => void) => { listeners.add(listener); return () => { listeners.delete(listener); }; };
const currentEpoch = () => epoch;
const currentResetEpoch = () => resetEpoch;

function beforeUnload(event: BeforeUnloadEvent): void {
  if (dirtyForms.size === 0) return;
  event.preventDefault();
  event.returnValue = "";   // the browser's own question for a reload or a closed tab (it ignores the text)
}

function sync(): void {
  if (typeof window === "undefined") return;
  if (dirtyForms.size > 0 && !listening) { window.addEventListener("beforeunload", beforeUnload); listening = true; }
  else if (dirtyForms.size === 0 && listening) { window.removeEventListener("beforeunload", beforeUnload); listening = false; }
}

/** Is anything on the page typed in and not saved? */
export function hasUnsaved(): boolean {
  return dirtyForms.size > 0;
}

/** The person agreed to throw the input away: forget every dirty form at once (they are unmounted or reloaded right after). `samePage`: the link stays on this page, so its forms are reset (`useDiscardResetKey`). */
export function discardUnsaved(samePage = false): void {
  dirtyForms.clear();
  sync();
  epoch += 1;
  if (samePage) resetEpoch += 1;
  listeners.forEach((listener) => listener());       // forms that are still mounted and still dirty add themselves again
}

/** A number that changes when input was discarded and the person stays on the same page: use it as the `key` of the page, so that its forms start from what is saved. */
export function useDiscardResetKey(): number {
  return useSyncExternalStore(subscribe, currentResetEpoch, currentResetEpoch);
}

/** Call with the "dirty" state of a form that sits on the page; it counts as unsaved while `dirty` is true and while it is mounted. */
export function useUnsavedGuard(dirty: boolean): void {
  const id = useId();
  const seen = useSyncExternalStore(subscribe, currentEpoch, currentEpoch);
  useEffect(() => {
    if (!dirty) return;
    dirtyForms.add(id);
    sync();
    return () => { dirtyForms.delete(id); sync(); };
  }, [dirty, id, seen]);
}
