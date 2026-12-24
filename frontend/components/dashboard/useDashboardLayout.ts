"use client";

import { useCallback, useEffect, useState } from "react";
import { api } from "@/lib/api";
import { DashboardLayout, factoryLayout, LayoutSource, normalizeLayout } from "@/lib/dashboardCards";

export interface LayoutState {
  layout: DashboardLayout;
  source: LayoutSource;
}

function fromAnswer(answer: unknown): LayoutState {
  const raw = (answer ?? {}) as { layout?: unknown; source?: unknown };
  const layout = normalizeLayout(raw.layout);
  if (!layout) return { layout: factoryLayout(), source: "factory" };
  const source = raw.source === "user" || raw.source === "role" || raw.source === "global" ? raw.source : "factory";
  return { layout, source };
}

/**
 * The layout that applies to the account: its own, else the default of its role, else the default for everyone, else the factory layout.
 * `null` while it is loading: nothing is mounted before the answer is there, because a card that is off must not ask for its data even once.
 * A server that does not know the endpoint (an older one) or an answer that is not a layout means the factory layout: the dashboard never stays empty.
 */
export function useDashboardLayout() {
  const [state, setState] = useState<LayoutState | null>(null);

  useEffect(() => {
    let active = true;
    api.dashboardLayout().then((answer) => { if (active) setState(fromAnswer(answer)); }).catch(() => { if (active) setState(fromAnswer(null)); });
    return () => { active = false; };
  }, []);

  /** Ask again (after a default was saved or removed: the account may follow it). */
  const reload = useCallback(async () => {
    try { setState(fromAnswer(await api.dashboardLayout())); } catch { /* keep what is shown */ }
  }, []);

  /** Saves the own layout (`null`: restore the default) and shows what the server says applies now. */
  const save = useCallback(async (layout: DashboardLayout | null) => {
    setState(fromAnswer(await api.saveDashboardLayout(layout)));
  }, []);

  return { state, reload, save };
}
