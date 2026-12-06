"use client";

import { useCallback, useState } from "react";

/** Who changed the object in the meantime and when (both only when the server knows); see `ConflictNotice`. */
export interface EditConflict { by: string | null; at: string | null }

/** The plain "changed in the meantime" code the 1.42 checks answer with when nobody is known to have saved. */
const GENERIC_CONFLICT_CODE = "EINTRAG_WURDE_INZWISCHEN_GEAENDERT_NEU_LADEN_UND_AENDERUNGEN_B5A5CE87";
const NAMED_CONFLICT_CODE = "EDIT_CONFLICT_BY";
/** The rule lifecycle (R22) has its own version mark and its own code; the parameters are the same (`by`, `at`). */
const LIFECYCLE_CONFLICT_CODE = "RULE_LIFECYCLE_CHANGED";

/**
 * Is this the answer to a save made with a stale `expected_version` (R23)? Gives who/when when the server told, otherwise nulls.
 * Any other failure (also another 409) is not a conflict and returns null, so the caller shows its normal error.
 */
export function editConflictOf(error: unknown): EditConflict | null {
  if (!error || typeof error !== "object") return null;
  const { status, code, params } = error as { status?: unknown; code?: unknown; params?: unknown };
  if (status !== 409 || (code !== NAMED_CONFLICT_CODE && code !== GENERIC_CONFLICT_CODE && code !== LIFECYCLE_CONFLICT_CODE)) return null;
  const p = params && typeof params === "object" ? params as Record<string, unknown> : {};
  const by = typeof p.by === "string" && p.by ? p.by : null;
  const at = typeof p.at === "string" && p.at ? p.at : null;
  return { by, at: by ? at : null };
}

/**
 * State for the conflict notice of one form: `capture(err)` returns true (and remembers who/when) when the save failed because
 * somebody else saved first; the form then shows `<ConflictNotice>` instead of its generic error and keeps what was typed.
 * Call `clear()` after a successful save and after the form was reloaded.
 */
export function useEditConflict() {
  const [conflict, setConflict] = useState<EditConflict | null>(null);
  const capture = useCallback((error: unknown): boolean => {
    const found = editConflictOf(error);
    if (found) setConflict(found);
    return found !== null;
  }, []);
  const clear = useCallback(() => setConflict(null), []);
  return { conflict, capture, clear };
}
