import { useEffect, useRef } from "react";
import { isShortcutBlocked } from "@/lib/ruleShortcuts";

/** The keys of the approvals list (R15 pattern). None of them changes anything: deciding always goes through the detail page and its dialog. */
export type ApprovalShortcut = "next" | "prev" | "search" | "open" | "help";

export const APPROVAL_SHORTCUTS: { action: ApprovalShortcut; keys: string[] }[] = [
  { action: "next", keys: ["j", "↓"] },
  { action: "prev", keys: ["k", "↑"] },
  { action: "search", keys: ["/"] },
  { action: "open", keys: ["Enter"] },
  { action: "help", keys: ["?"] },
];

type KeyLike = Pick<KeyboardEvent, "key" | "ctrlKey" | "metaKey" | "altKey">;

/** Maps a key press to an action, or null. Arrow keys and Enter only count once a row is under the cursor, so the page still scrolls and links still open. */
export function approvalShortcutFor(e: KeyLike, hasCursor: boolean): ApprovalShortcut | null {
  if (e.ctrlKey || e.metaKey || e.altKey) return null;
  switch (e.key) {
    case "j": return "next";
    case "k": return "prev";
    case "ArrowDown": return hasCursor ? "next" : null;
    case "ArrowUp": return hasCursor ? "prev" : null;
    case "Enter": return hasCursor ? "open" : null;
    case "/": return "search";
    case "?": return "help";
    default: return null;
  }
}

/** Enter on a link or a button belongs to that link or button. */
const OWN_ENTER = "a, button, summary, input, textarea, select, [role='button'], [role='link'], [role='menuitem']";

export function useApprovalShortcuts(onAction: (action: ApprovalShortcut) => void, hasCursor: boolean, enabled = true) {
  const latest = useRef({ onAction, hasCursor });
  latest.current = { onAction, hasCursor };
  useEffect(() => {
    if (!enabled) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.defaultPrevented || isShortcutBlocked(e.target)) return;
      const action = approvalShortcutFor(e, latest.current.hasCursor);
      if (!action) return;
      if (action === "open" && (e.target as HTMLElement | null)?.closest?.(OWN_ENTER)) return;
      e.preventDefault();
      latest.current.onAction(action);
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [enabled]);
}
