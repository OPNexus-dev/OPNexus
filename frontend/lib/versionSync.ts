"use client";

import { useEffect, useRef } from "react";

type Listener = (from: string | undefined, to: string) => void;
const listeners = new Map<string, Set<Listener>>();

/**
 * Several forms of one page write the same server object (the governance settings: duty switches and the cleanup lists). Each keeps the
 * `version` it was filled from, so after one of them saved, the others would hold a stale version and their next save would be refused
 * as a conflict with the user's own change. The saving form announces `from -> to`; a sibling whose version still IS `from` (nothing
 * else changed the object since it loaded, because the save itself was checked against `from`) adopts `to`. A sibling that saw an
 * outside change keeps its old version and so still reports the conflict.
 */
export function announceVersion(kind: string, from: string | undefined, to: string | undefined) {
  if (!to || to === from) return;
  listeners.get(kind)?.forEach((listener) => listener(from, to));
}

export function useVersionSync(kind: string, current: string | undefined, adopt: (version: string) => void) {
  const currentRef = useRef(current);
  currentRef.current = current;
  const adoptRef = useRef(adopt);
  adoptRef.current = adopt;
  useEffect(() => {
    const listener: Listener = (from, to) => { if (currentRef.current === from) adoptRef.current(to); };
    let set = listeners.get(kind);
    if (!set) listeners.set(kind, (set = new Set()));
    set.add(listener);
    return () => { set.delete(listener); };
  }, [kind]);
}
