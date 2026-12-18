"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { api, DashboardSummary, NotificationProblem } from "@/lib/api";
import { isSessionEnd, nextDelay, rememberAfterLogin, WALLBOARD_FAST_MS, WALLBOARD_REQUEST_TIMEOUT_MS, WALLBOARD_UPDATES_MS } from "@/lib/wallboard";

/** One read with a time limit: no answer after WALLBOARD_REQUEST_TIMEOUT_MS aborts the request, which then fails like any other error (no hanging chain of reads). */
async function withTimeout<T>(call: (options: RequestInit) => Promise<T>): Promise<T> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  // The race makes the limit hold even where a layer below does not pass the signal on to the network call.
  const expired = new Promise<never>((_, reject) => {
    timer = setTimeout(() => { controller.abort(); reject(new DOMException("The read took too long", "TimeoutError")); }, WALLBOARD_REQUEST_TIMEOUT_MS);
  });
  try { return await Promise.race([call({ signal: controller.signal }), expired]); } finally { clearTimeout(timer); }
}

export interface UpdateRow { hostId: string; hostName: string; kind: "update" | "major_update"; }
export interface WallboardData {
  summary: DashboardSummary | null;
  /** null = not asked (the account may not read it) or not answered yet; see `problemsKnown`. */
  problems: NotificationProblem[] | null;
  updates: UpdateRow[] | null;
  /** When the last complete read of the fast part succeeded (ms since epoch); null before the first. */
  lastOkAt: number | null;
  /** Reads that failed one after the other (0 = the last one worked). */
  failures: number;
  /** The server refused the summary (403): this account may not see the wallboard at all. */
  forbidden: boolean;
}

/**
 * Reads what the wallboard shows, on its own timers: the summary and the open alarms often, the firmware state of each firewall
 * rarely (it asks the firewall itself). A failing read keeps the numbers on screen and retries with a growing delay, it never
 * piles up messages. A 401 (the session is over) sends the browser to the sign-in page, which brings it back here afterwards.
 * `mayProblems` / `mayUpdates` come from the account's permissions (null = not known yet: nothing is asked until it is).
 */
export function useWallboardData(mayProblems: boolean | null, mayUpdates: boolean | null): WallboardData {
  const router = useRouter();
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [problems, setProblems] = useState<NotificationProblem[] | null>(null);
  const [updates, setUpdates] = useState<UpdateRow[] | null>(null);
  const [lastOkAt, setLastOkAt] = useState<number | null>(null);
  const [failures, setFailures] = useState(0);
  const [forbidden, setForbidden] = useState(false);
  const summaryRef = useRef<DashboardSummary | null>(null);
  const ended = useRef(false);

  // The router is kept in a ref: the timers below must not start over because a render handed out a new router object.
  const routerRef = useRef(router);
  routerRef.current = router;
  const endSession = useCallback(() => {
    if (ended.current) return;
    ended.current = true;
    rememberAfterLogin("/wallboard");
    routerRef.current.replace("/login");
  }, []);

  // Fast part: summary + open alarms.
  useEffect(() => {
    if (mayProblems === null) return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let misses = 0;
    // One read at a time (P12 M2): a screen that wakes while a read is still waiting for a slow server must not start a second chain of timers; it asks for
    // one more read right after the running one instead.
    let running = false;
    let again = false;

    const run = async () => {
      if (cancelled || ended.current) return;
      if (running) { again = true; return; }
      running = true;
      try {
        const [dash, probs] = await Promise.allSettled([withTimeout((o) => api.dashboard(o)), mayProblems ? withTimeout((o) => api.notificationProblems(false, o)) : Promise.resolve(null)]);
        if (cancelled) return;
        const ended401 = [dash, probs].some((r) => r.status === "rejected" && isSessionEnd(r.reason));
        if (ended401) { endSession(); return; }
        if (dash.status === "fulfilled") { summaryRef.current = dash.value; setSummary(dash.value); setForbidden(false); }
        else if (dash.reason && (dash.reason as { status?: number }).status === 403) setForbidden(true);
        if (probs.status === "fulfilled" && probs.value) setProblems(probs.value);
        const complete = dash.status === "fulfilled" && probs.status === "fulfilled";
        if (complete) { misses = 0; setLastOkAt(Date.now()); } else misses += 1;
        setFailures(misses);
        timer = setTimeout(run, again ? 0 : nextDelay(misses, WALLBOARD_FAST_MS));
      } finally {
        running = false;
        again = false;
      }
    };

    // A screen that was asleep (screen saver, hidden tab) reads again as soon as it is shown.
    const onVisible = () => {
      if (document.visibilityState !== "visible" || cancelled) return;
      if (running) { again = true; return; }
      if (timer) clearTimeout(timer);
      void run();
    };
    document.addEventListener("visibilitychange", onVisible);
    void run();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [mayProblems, endSession]);

  // Slow part: firmware state, one firewall after the other.
  const haveSummary = summary !== null;
  useEffect(() => {
    if (mayUpdates === null || !haveSummary) return;
    if (!mayUpdates) { setUpdates([]); return; }
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const cycle = async () => {
      const hosts = (summaryRef.current?.hosts ?? []).filter((h) => h.status === "online");
      const rows: UpdateRow[] = [];
      for (const host of hosts) {
        if (cancelled) return;
        try {
          const status = (await withTimeout((o) => api.hostMaintenance(host.id, o))).state?.firmware_status;
          if (status === "update" || status === "upgrade") rows.push({ hostId: host.id, hostName: host.name, kind: status === "upgrade" ? "major_update" : "update" });
        } catch (e) {
          if (isSessionEnd(e)) { endSession(); return; }
          // unreachable right now: it is an alarm of its own (host offline), not an update row
        }
      }
      if (cancelled) return;
      setUpdates(rows);
      timer = setTimeout(cycle, WALLBOARD_UPDATES_MS);
    };
    void cycle();
    return () => { cancelled = true; if (timer) clearTimeout(timer); };
  }, [mayUpdates, haveSummary, endSession]);

  return { summary, problems, updates, lastOkAt, failures, forbidden };
}
