"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { api, DashboardSummary } from "@/lib/api";
import { useLanguage } from "@/components/LanguageProvider";

/**
 * The one call `/api/dashboard` (right: hosts.read, the right of the page). Everything else a card shows comes from an endpoint of its own with its
 * own right; a new card must never hang its data on this answer (the server leaves out what the role may not read, but the rule stays: own endpoint).
 *
 * Pending confirmations expire after a few minutes, so the summary is kept fresh. The refresh does what the first load does (summary, the list of reachable
 * firewalls, clearing an old error banner): a first load that failed (the backend was restarting) is healed by the next refresh instead of leaving the banner
 * and the warnings tile on "unknown" for good. A failing refresh keeps what is shown. A fresh install (nothing to manage, setup assistant never finished) is sent to the setup assistant.
 */
export function useDashboardSummary() {
  const { errorMessage } = useLanguage();
  const router = useRouter();
  const routerRef = useRef(router);
  routerRef.current = router;
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [reachable, setReachable] = useState<DashboardSummary["hosts"] | null>(null);
  const [error, setError] = useState<string | null>(null);

  // The firewalls that can be asked (not offline, not disabled). The list only changes when the SET of firewalls changes, not with every refresh: the
  // firmware hints of the warnings read every one of them and must not start again every 15 seconds.
  const apply = (data: DashboardSummary) => {
    setSummary(data);
    setError(null);
    const next = data.hosts.filter((h) => h.status !== "offline" && h.status !== "disabled");
    setReachable((prev) => (prev && prev.length === next.length && prev.every((h, i) => h.id === next[i].id) ? prev : next));
  };
  const applyRef = useRef(apply);
  applyRef.current = apply;

  useEffect(() => {
    let active = true;
    const timer = setInterval(() => {
      api.dashboard().then((data) => { if (active) applyRef.current(data); }).catch(() => {});
    }, 15000);
    return () => { active = false; clearInterval(timer); };
  }, []);

  // The first load, and "Try again" after a failed one (the same call, the same healing).
  const load = useCallback(() => {
    let active = true;
    api
      .dashboard()
      .then((data) => {
        if (!active) return;
        applyRef.current(data);
        if (data.hosts.length === 0) {
          Promise.all([api.me(), api.settings()])
            .then(([me, prefs]) => {
              if (active && me.role !== "read_only" && !prefs.setup_done) routerRef.current.replace("/setup");
            })
            .catch(() => {});
        }
      })
      .catch((e) => { if (active) setError(errorMessage(e, "dashboard.loadFailed")); });
    return () => {
      active = false;
    };
  }, [errorMessage]);
  useEffect(() => load(), [load]);

  const retry = useCallback(() => { setError(null); load(); }, [load]);

  return { summary, reachable, error, retry };
}
