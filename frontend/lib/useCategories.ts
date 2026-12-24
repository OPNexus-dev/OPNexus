"use client";

import { useEffect, useMemo, useState } from "react";
import { api, FirewallCategory } from "@/lib/api";
import { categoryMap } from "@/lib/categoryAssign";

/** The central categories for the rule and alias pages. `list` is null while loading; `failed` when they could not be read (the page works without them). */
export function useCategories(): { list: FirewallCategory[] | null; byId: Map<string, FirewallCategory>; failed: boolean; reload: () => void } {
  const [list, setList] = useState<FirewallCategory[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [n, setN] = useState(0);
  useEffect(() => {
    let active = true;
    Promise.resolve().then(() => api.listCategories()).then((rows) => { if (active) { setList(rows); setFailed(false); } }).catch(() => { if (active) { setList([]); setFailed(true); } });
    return () => { active = false; };
  }, [n]);
  const byId = useMemo(() => categoryMap(list), [list]);
  return { list, byId, failed, reload: () => setN((x) => x + 1) };
}
