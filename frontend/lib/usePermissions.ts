"use client";

import { useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import { forgetApprovalSummary } from "@/lib/approval";
import { forgetRuleLifecycle } from "@/lib/ruleLifecycle";
import { isWritePermission } from "@/lib/presentation";
import { usePresentation } from "@/lib/usePresentation";

// What the signed-in account may do (R29). The server decides again on every request: this only shows or greys out controls.
// One request is shared by every component of the page; it is asked again after a minute or when the page calls
// `forgetPermissions()` (sign-in, sign-out, a role that was just changed).
export interface Held {
  loaded: boolean;
  permissions: ReadonlySet<string>;
  /** The server told us what the account holds (an older answer has only the role name: then nothing is hidden or greyed out here). */
  known: boolean;
  /** Holds nothing that changes anything. */
  readOnly: boolean;
  /** The key of the account's role (`admin`, `operator`, `read_only` or a custom role); empty while unknown. */
  role: string;
  /** What the role is called (the name a person gave a custom role; the key for a built-in one): lock texts name the role by it, never by its key. */
  roleName: string;
}

const EMPTY: Held = { loaded: false, known: false, permissions: new Set(), readOnly: false, role: "", roleName: "" };
const MAX_AGE_MS = 60_000;
let cache: { at: number; promise: Promise<Held> } | null = null;
// Bumped by forgetPermissions(): an answer to a question asked before must never overwrite the newer one (found by a test that
// switched roles between two cases: the previous role's late answer arrived after the new one and showed its buttons).
let generation = 0;

const listeners = new Set<() => void>();

/** Throw the answer away and let every component that shows something depending on it ask again: after signing in or out (the
 *  next account may hold something else, and the old answer must never decide what it sees) and after a role was changed. */
export function forgetPermissions(): void {
  cache = null;
  generation += 1;
  forgetApprovalSummary();
  forgetRuleLifecycle();
  for (const listener of listeners) listener();
}

function load(): Promise<Held> {
  if (cache && Date.now() - cache.at < MAX_AGE_MS) return cache.promise;
  const promise = Promise.resolve()
    .then(() => api.me())      // inside the chain: a failing or missing call is "unknown" (nothing locked), never an exception in an effect
    .then((state): Held => ({
      loaded: true,
      known: state.permissions !== undefined,
      permissions: new Set(state.permissions ?? []),
      readOnly: state.read_only ?? state.role === "read_only",
      role: state.role ?? "",
      roleName: state.role_name ?? state.role ?? "",
    }))
    .catch((): Held => {
      cache = null;
      return EMPTY;
    });
  cache = { at: Date.now(), promise };
  return promise;
}

export function usePermissions(): Held {
  const [held, setHeld] = useState<Held>(EMPTY);
  useEffect(() => {
    let active = true;
    const ask = () => {
      const asked = generation;
      load().then((h) => {
        if (active && h.loaded && asked === generation) setHeld(h);
      });
    };
    ask();
    listeners.add(ask);
    return () => {
      active = false;
      listeners.delete(ask);
    };
  }, []);
  // Presentation mode (A11) only looks: every page that greys out its write controls for a read-only role does so here as well.
  // (The API layer refuses writes in this mode too; this spares people a button that can only answer "not now".)
  const presenting = usePresentation();
  return useMemo(() => (presenting && !held.readOnly ? { ...held, readOnly: true } : held), [held, presenting]);
}

/** May the account do this? Optimistic until the answer is known: pages wrap their controls in <fieldset disabled>, and briefly
 *  enabled controls that get disabled a moment later are less confusing than everything flashing disabled for an administrator.
 *  While presentation mode is on, nothing that changes something may be done (the API layer answers 423), so a write permission is "not held"
 *  here and the controls are greyed out like those of a read-only role (P12 N4). A control that stays visible and says why it is disabled passes
 *  `showInPresentation` and checks `usePresentation()` itself. */
export function useCan(permission: string, showInPresentation = false): boolean {
  const held = usePermissions();
  const presenting = usePresentation();
  if (presenting && !showInPresentation && isWritePermission(permission)) return false;
  return !held.loaded || !held.known || held.permissions.has(permission);
}

/** Strict version for what should only be shown to those who hold it (false until known). Not held while presentation mode is on for a write permission. */
export function useHolds(permission: string): boolean {
  const held = usePermissions();
  const presenting = usePresentation();
  if (presenting && isWritePermission(permission)) return false;
  return held.loaded && held.permissions.has(permission);
}

/** May a request that needs this permission be sent? `null` until the answer is known, so a page waits instead of firing a call
 *  that a limited role would only get a 403 for. Unlike `useCan` this is never optimistic; a server that does not say what the
 *  account holds is asked anyway (it decides). */
export function usePermitted(permission: string): boolean | null {
  const held = usePermissions();
  if (!held.loaded) return null;
  return !held.known || held.permissions.has(permission);
}
