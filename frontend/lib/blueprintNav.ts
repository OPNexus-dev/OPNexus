"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { forgetMayRead, mayRead } from "@/lib/mayRead";
import { usePermissions } from "@/lib/usePermissions";

// The switch "Blueprints" (Settings, governance ``blueprints_enabled``, default off) decides whether the web interface shows blueprints at all:
// the menu entry, the command palette entry and the action on the hosts page. With the switch off (and a server that does not know it) none of
// them exists, so the interface is what it was before R20. One request serves the whole page; it is asked again after a minute, after the
// settings form saved the switch and after sign-in or sign-out.

const MAX_AGE_MS = 60_000;

interface Store { enabled: boolean; loaded: boolean; at: number }
let store: Store = { enabled: false, loaded: false, at: 0 };
let inflight: Promise<void> | null = null;
const subscribers = new Set<() => void>();

function publish(next: Partial<Store>) {
  store = { ...store, ...next };
  subscribers.forEach((fn) => fn());
}

async function ask(): Promise<void> {
  try {
    if (!(await mayRead("governance.read"))) { publish({ enabled: false, loaded: true, at: Date.now() }); return; }   // the server would only answer 403
    const governance = await api.getGovernance();
    publish({ enabled: governance.blueprints_enabled === true, loaded: true, at: Date.now() });
  } catch {
    // Not allowed to read it (or not reachable): the same as "off". Nothing is shown that could not be used anyway.
    publish({ enabled: false, loaded: true, at: Date.now() });
  }
}

function ensure(): void {
  if (inflight || (store.loaded && Date.now() - store.at < MAX_AGE_MS)) return;
  inflight = ask().finally(() => { inflight = null; });
}

/** The settings form saved the switch: everybody that shows something about it follows at once. */
export function setBlueprintsEnabled(enabled: boolean): void {
  publish({ enabled, loaded: true, at: Date.now() });
}

/** Back to "unknown": sign-in, sign-out, tests. */
export function resetBlueprintSwitch(): void {
  forgetMayRead();
  store = { enabled: false, loaded: false, at: 0 };
  inflight = null;
  subscribers.forEach((fn) => fn());
}

export interface BlueprintNav {
  /** The pages and actions of blueprints are shown: the switch is on and the account may read the policies. */
  visible: boolean;
  /** The switch alone (the page itself says "switched off" even for an account that cannot see the menu entry). */
  enabled: boolean;
  loaded: boolean;
}

export function useBlueprintNav(): BlueprintNav {
  const held = usePermissions();
  const [, bump] = useState(0);
  useEffect(() => {
    const fn = () => bump((n) => n + 1);
    subscribers.add(fn);
    ensure();
    return () => { subscribers.delete(fn); };
  }, []);
  const known = held.loaded && held.known;
  const allowed = !known || held.permissions.has("policy.read");
  return { visible: store.enabled && allowed, enabled: store.enabled, loaded: store.loaded };
}
