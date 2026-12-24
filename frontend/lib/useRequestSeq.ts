"use client";

import { useCallback, useEffect, useRef } from "react";

/**
 * Guard against an old answer landing under a newer choice (switching the firewall or the object while a read is still running, a slow poll that
 * returns after the user's own action). `const current = begin();` before the request, `if (!current()) return;` after it: `current()` is false as soon
 * as `begin()` was called again (the choice changed or the next request started) or the component is gone, so only the latest request may set state.
 */
export function useRequestSeq(): () => () => boolean {
  const seq = useRef(0);
  useEffect(() => () => { seq.current += 1; }, []);
  return useCallback(() => {
    seq.current += 1;
    const mine = seq.current;
    return () => seq.current === mine;
  }, []);
}
