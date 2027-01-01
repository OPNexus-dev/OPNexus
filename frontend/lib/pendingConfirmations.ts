import { useEffect, useRef } from "react";

/** Sent by the API client after every call that may have changed something: the bar looks again at once. */
export const WRITE_EVENT = "opnexus:write";
/** Sent by the bar when an object left the list (confirmed, taken back, or its time ran out): a page that shows it reads again. */
export const DECIDED_EVENT = "opnexus:confirmations";

export function announce(name: string): void {
  if (typeof window !== "undefined") window.dispatchEvent(new Event(name));
}

/** Calls `reload` when a change was confirmed or taken back in the bar. */
export function useOnConfirmationsChanged(reload: () => unknown): void {
  const latest = useRef(reload);
  latest.current = reload;
  useEffect(() => {
    const listen = () => { void latest.current(); };
    window.addEventListener(DECIDED_EVENT, listen);
    return () => window.removeEventListener(DECIDED_EVENT, listen);
  }, []);
}
