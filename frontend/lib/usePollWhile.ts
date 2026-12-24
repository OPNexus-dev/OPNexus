"use client";

import { useEffect, useRef } from "react";

/**
 * Calls `load` every `intervalMs` while `live` is true, one call after the other (the next timer is armed when the previous call has ended).
 *
 * The timer is re-armed in a `finally` whatever the call did: a list that polled "while a job is running" used to stop for good after ONE failed
 * read (a 502 while the backend restarts), because the next timer was only set by an effect that depends on the loaded data, and a failed read
 * does not change the data. Here a failure is simply tried again at the next tick; `load` itself shows the error. The first call is NOT made
 * here (the caller loads once when it opens); the poll starts `intervalMs` after `live` turns true and stops when it turns false or on unmount.
 */
export function usePollWhile(live: boolean, load: () => unknown, intervalMs: number): void {
  const latest = useRef(load);
  useEffect(() => { latest.current = load; });
  useEffect(() => {
    if (!live) return;
    let stopped = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const tick = async () => {
      try { await latest.current(); } catch { /* shown by load; the next tick tries again */ } finally { if (!stopped) timer = setTimeout(() => void tick(), intervalMs); }
    };
    timer = setTimeout(() => void tick(), intervalMs);
    return () => { stopped = true; if (timer) clearTimeout(timer); };
  }, [live, intervalMs]);
}
