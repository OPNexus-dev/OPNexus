"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { forgetMayRead, mayRead } from "@/lib/mayRead";
import { usePermissions } from "@/lib/usePermissions";

// The switch "Guarded Change" (Settings, governance ``guarded_change_enabled``, default off) decides whether the web interface shows Guarded Change:
// the menu entry, guarded deploy on the rules page and the readiness line on the host pages. A Guarded Change LOCK stays visible whatever it says;
// running operations, locks and alarms are never stopped by it. One request serves the whole page; it is asked again after a minute, after the
// settings form saved the switch and after sign-in or sign-out.

const MAX_AGE_MS = 60_000;

interface Store { enabled: boolean; experimental: boolean; loaded: boolean; at: number }
let store: Store = { enabled: false, experimental: false, loaded: false, at: 0 };
let inflight: Promise<void> | null = null;
const subscribers = new Set<() => void>();

function publish(next: Partial<Store>) {
  store = { ...store, ...next };
  subscribers.forEach((fn) => fn());
}

async function ask(): Promise<void> {
  try {
    if (!(await mayRead("governance.read"))) { publish({ enabled: false, experimental: false, loaded: true, at: Date.now() }); return; }   // the server would only answer 403
    const governance = await api.getGovernance();
    publish({ enabled: governance.guarded_change_enabled === true, experimental: governance.guarded_change_experimental_enabled === true, loaded: true, at: Date.now() });
  } catch {
    // Not allowed to read it (or not reachable): the same as "off". Nothing is shown that could not be used anyway.
    publish({ enabled: false, experimental: false, loaded: true, at: Date.now() });
  }
}

function ensure(): void {
  if (inflight || (store.loaded && Date.now() - store.at < MAX_AGE_MS)) return;
  inflight = ask().finally(() => { inflight = null; });
}

/** The settings form saved the switch: everybody that shows something about it follows at once. */
export function setGuardedChangeEnabled(enabled: boolean): void {
  publish({ enabled, loaded: true, at: Date.now() });
}

export function setGuardedChangeExperimentalState(experimental: boolean): void {
  publish({ experimental });
}

/** Back to "unknown": sign-in, sign-out, tests. */
export function resetGuardedChangeSwitch(): void {
  forgetMayRead();
  store = { enabled: false, experimental: false, loaded: false, at: 0 };
  inflight = null;
  subscribers.forEach((fn) => fn());
}

export interface GuardedChangeNav {
  /** The page and the actions of Guarded Change are shown: the switch is on and the account may read the policies. */
  visible: boolean;
  /** The switch alone (the page itself says "switched off" even for an account that cannot see the menu entry). */
  enabled: boolean;
  /** The experimental change types are offered (the server refuses them otherwise, whatever the interface shows). */
  experimental: boolean;
  loaded: boolean;
}

export function useGuardedChangeNav(): GuardedChangeNav {
  const held = usePermissions();
  const [, bump] = useState(0);
  useEffect(() => {
    const fn = () => bump((n) => n + 1);
    subscribers.add(fn);
    ensure();
    return () => { subscribers.delete(fn); };
  }, []);
  const known = held.loaded && held.known;
  const allowed = !known || held.permissions.has("guarded_change.read");
  return { visible: store.enabled && allowed, enabled: store.enabled, experimental: store.experimental, loaded: store.loaded };
}
