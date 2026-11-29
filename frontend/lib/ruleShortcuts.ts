import { useEffect, useRef } from "react";

/** What a key does on the rules page (R15). The page decides what each action means for the row under the cursor. */
export type ShortcutAction = "next" | "prev" | "search" | "edit" | "clone" | "toggle" | "select" | "help";

/** Look of the row the keyboard cursor stands on. An outline, so it is visible on a selected row as well. */
export const CURSOR_CLASS = "outline outline-2 -outline-offset-2 outline-brand-500";

/** The shortcuts, in the order the help dialog lists them. `keys` is what the help shows, `write` marks the ones that change something. */
export const SHORTCUTS: { action: ShortcutAction; keys: string[]; write: boolean }[] = [
  { action: "next", keys: ["j", "↓"], write: false },
  { action: "prev", keys: ["k", "↑"], write: false },
  { action: "search", keys: ["/"], write: false },
  { action: "select", keys: ["x"], write: false },
  { action: "edit", keys: ["e"], write: true },
  { action: "clone", keys: ["c"], write: true },
  { action: "toggle", keys: ["d"], write: true },
  { action: "help", keys: ["?"], write: false },
];

type KeyLike = Pick<KeyboardEvent, "key" | "ctrlKey" | "metaKey" | "altKey" | "repeat">;

/** A key that belongs to a text field, a select or an open menu or dialog is never a shortcut. */
export function isShortcutBlocked(target: EventTarget | null, root: Document = document): boolean {
  if (root.querySelector('[role="dialog"], [aria-modal="true"]')) return true;
  const el = target as HTMLElement | null;
  if (!el || typeof el.closest !== "function") return false;
  if (el.isContentEditable) return true;
  return !!el.closest('input, textarea, select, [contenteditable="true"], [role="menu"], [role="listbox"], [role="combobox"]');
}

/** Maps a key press to an action, or null. Arrow keys only count once a cursor exists, so the page still scrolls with them. */
export function shortcutFor(e: KeyLike, hasCursor: boolean): ShortcutAction | null {
  if (e.ctrlKey || e.metaKey || e.altKey) return null;
  switch (e.key) {
    case "j": return "next";
    case "k": return "prev";
    case "ArrowDown": return hasCursor ? "next" : null;
    case "ArrowUp": return hasCursor ? "prev" : null;
    case "/": return "search";
    case "?": return "help";
    // A held key must not repeat a change: one press, one action.
    case "x": return e.repeat ? null : "select";
    case "e": return e.repeat ? null : "edit";
    case "c": return e.repeat ? null : "clone";
    case "d": return e.repeat ? null : "toggle";
    default: return null;
  }
}

/** Next cursor position: from nothing, j starts at the first row and k at the last; at the ends the cursor stays. */
export function moveCursor(ids: string[], current: string | null, direction: "next" | "prev"): string | null {
  if (ids.length === 0) return null;
  const index = current === null ? -1 : ids.indexOf(current);
  if (index === -1) return direction === "next" ? ids[0] : ids[ids.length - 1];
  return ids[Math.min(ids.length - 1, Math.max(0, index + (direction === "next" ? 1 : -1)))];
}

/** Listens to the keyboard while the page is shown. The handler may change on every render; `enabled` switches the listener off. */
export function useRuleShortcuts(onAction: (action: ShortcutAction) => void, hasCursor: boolean, enabled = true) {
  const latest = useRef({ onAction, hasCursor });
  latest.current = { onAction, hasCursor };
  useEffect(() => {
    if (!enabled) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.defaultPrevented || isShortcutBlocked(e.target)) return;
      const action = shortcutFor(e, latest.current.hasCursor);
      if (!action) return;
      e.preventDefault();   // "/" would open the browser's quick find, an arrow would scroll
      latest.current.onAction(action);
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [enabled]);
}
