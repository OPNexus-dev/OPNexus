"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { api, ApprovalCall, ApprovalRequest, ApprovalSummary } from "@/lib/api";
import type { ApprovalArea } from "@/lib/approvalAreas";
import { forgetMayRead, mayRead } from "@/lib/mayRead";

export const APPROVAL_REQUIRED = "APPROVAL_REQUIRED";

/**
 * What the server said when it refused a rollout for want of an approval (R18): the firewalls, whether this account may ask for the
 * approval at all, and the call that was refused (the API client keeps it on the error, so no button has to rebuild it).
 */
export interface ApprovalNeeded {
  hosts: string;
  hostIds: string[];
  routeKey: string;
  canRequest: boolean;
  call: ApprovalCall;
}

/** Reads the refusal. Anything that is not an APPROVAL_REQUIRED with a recorded call is no business of this module. */
export function approvalNeeded(error: unknown): ApprovalNeeded | null {
  // Read by shape, not by class: the error may come from another copy of the API client (a test double, a bundle boundary).
  const e = error as { code?: unknown; call?: ApprovalCall; params?: unknown } | null;
  if (!e || typeof e !== "object" || e.code !== APPROVAL_REQUIRED || !e.call) return null;
  // The params arrive as the server sent them (a list and a flag among the strings): read them as what they are.
  const params = (e.params && typeof e.params === "object" ? e.params : {}) as Record<string, unknown>;
  const hostIds = Array.isArray(params.host_ids) ? params.host_ids.filter((h): h is string => typeof h === "string") : [];
  return {
    hosts: typeof params.hosts === "string" ? params.hosts : "",
    hostIds,
    routeKey: typeof params.route_key === "string" ? params.route_key : "",
    // Missing means the server did not say: let the person try, the server answers for itself.
    canRequest: params.can_request !== false,
    call: e.call,
  };
}

/** Opens the dialog and resolves when it is closed: with the filed request, or ``null`` when nothing was filed. */
export type AskApproval = (needed: ApprovalNeeded) => Promise<ApprovalRequest | null>;

export type ApprovalOutcome<T> = { pending: false; value: T } | { pending: true; request: ApprovalRequest | null };

/**
 * Runs a rollout that the server may refuse with APPROVAL_REQUIRED. Once. When it does, ``ask`` shows the request dialog and the
 * outcome is ``pending``: the change is NOT made, and it is NOT repeated here: after an approval the approver rolls it out (the server
 * runs the stored call). Any other error goes on as it is. Without ``ask`` (no dialog host mounted) the refusal goes on as an error too,
 * so the person still reads "this needs an approval" and nothing is lost silently. The server stays the one that decides.
 */
export async function withApproval<T>(run: () => Promise<T>, ask: AskApproval | null): Promise<ApprovalOutcome<T>> {
  try {
    return { pending: false, value: await run() };
  } catch (e) {
    const needed = approvalNeeded(e);
    if (!needed || !ask) throw e;
    return { pending: true, request: await ask(needed) };
  }
}

// ---------------------------------------------------------------------------------------------------------------------------------
// The summary and the open requests, shared by every component that shows something about them.
// One request serves the whole page; it is asked again every minute and when the window gets the focus again.

const POLL_MS = 60_000;

interface Store {
  summary: ApprovalSummary | null;
  /** The summary as the server sent it, also while the duty is off (the navigation shows its entry while requests are still open). */
  raw: ApprovalSummary | null;
  loaded: boolean;
  open: ApprovalRequest[];
  /** The account may not read approvals (403): ask no more until the next sign-in. */
  denied: boolean;
  at: number;
}

const initial = (): Store => ({ summary: null, raw: null, loaded: false, open: [], denied: false, at: 0 });
let store: Store = initial();
let inflight: Promise<void> | null = null;
/** A refresh was asked for while one was running: that one may have read the server before the change the caller just made, so one more follows it. */
let rerun = false;
/** Counts the sign-ins and sign-outs: an answer that was asked for under an earlier count is dropped (it may belong to the previous account). */
let generation = 0;
let timer: ReturnType<typeof setInterval> | null = null;
const subscribers = new Set<() => void>();

function publish(next: Store) {
  store = next;
  for (const notify of subscribers) notify();
}

async function fetchState(gen: number): Promise<void> {
  if (store.denied) return;
  let summary: ApprovalSummary | null = null;
  let denied = false;
  if (!(await mayRead("approvals.read"))) {
    // No right to read approvals: ask nothing (the server would only answer 403, which shows as an error in the console) until the next sign-in.
    if (gen === generation) publish({ summary: null, raw: null, loaded: true, open: [], denied: true, at: Date.now() });
    return;
  }
  try {
    summary = await api.approvalSummary();
  } catch (e) {
    // 403: no right to read approvals. Anything else (offline, an older server without the endpoint): treated as "off", asked again later.
    denied = (e as { status?: number } | null)?.status === 403;
  }
  let open: ApprovalRequest[] = [];
  // The list of open requests only when there are any: with the duty off (the default) nothing beyond the summary is ever asked.
  if (summary?.enabled && summary.open > 0) {
    try {
      open = await api.listApprovals({ status: "open", limit: 200 });
    } catch {
      open = [];
    }
  }
  if (gen === generation) publish({ summary: summary?.enabled ? summary : null, raw: summary, loaded: true, open, denied, at: Date.now() });
}

/**
 * Asks the server now (one request at a time) and tells everyone who shows something about it. A call that comes while a request is running is not answered with
 * that request (its data may be from before the change the caller just made, e.g. a decision): it makes exactly one more request after it, and all such calls share it.
 */
export function refreshApprovals(): Promise<void> {
  if (inflight) {
    rerun = true;
    return inflight;
  }
  const gen = generation;
  inflight = (async () => {
    do {
      rerun = false;
      await fetchState(gen);
    } while (rerun && gen === generation);
  })().finally(() => { if (gen === generation) inflight = null; });
  return inflight;
}

/** Forget everything: after signing in or out the next account may see something else. */
export function forgetApprovalSummary(): void {
  forgetMayRead();
  generation += 1;
  store = initial();
  inflight = null;
  rerun = false;
  for (const notify of subscribers) notify();
  if (subscribers.size > 0) void refreshApprovals();
}

function onFocus() {
  void refreshApprovals();
}

function subscribe(notify: () => void): () => void {
  subscribers.add(notify);
  if (subscribers.size === 1) {
    timer = setInterval(() => void refreshApprovals(), POLL_MS);
    if (typeof window !== "undefined") window.addEventListener("focus", onFocus);
  }
  if (!store.loaded || (!store.denied && Date.now() - store.at > POLL_MS)) void refreshApprovals();
  return () => {
    subscribers.delete(notify);
    if (subscribers.size === 0) {
      if (timer) clearInterval(timer);
      timer = null;
      if (typeof window !== "undefined") window.removeEventListener("focus", onFocus);
    }
  };
}

function useStore(): Store {
  const [, setTick] = useState(0);
  useEffect(() => subscribe(() => setTick((n) => n + 1)), []);
  return store;
}

/** One kind of change, several (a batch of rows), or none named. undefined inside means "unknown kind": the strict case. */
export type AreaArg = ApprovalArea | undefined | readonly (ApprovalArea | undefined)[];

/** Is a change of this area under the duty (Q-1)? No area named, an unknown one, or a server that does not send the areas: yes (strict, as before). Several: any. */
function areaCovered(summary: ApprovalSummary, area: AreaArg): boolean {
  const named = Array.isArray(area) ? (area as readonly (ApprovalArea | undefined)[]) : [area as ApprovalArea | undefined];
  if (!summary.areas || named.length === 0) return true;
  return named.some((a) => a === undefined || summary.areas!.includes(a));
}

/** Does the duty apply to a rollout to these firewalls (of this kind of change), for this account? Only a hint for labels: the 409 stays the net. */
export function approvalRequiredFor(summary: ApprovalSummary | null, hostIds: readonly string[] | undefined, area?: AreaArg): boolean {
  if (!summary || !summary.enabled || summary.exempt) return false;
  if (!areaCovered(summary, area)) return false;
  if (summary.mode === "all") return true;
  if (summary.mode !== "selected" || !hostIds || hostIds.length === 0) return false;
  return hostIds.some((id) => summary.host_ids.includes(id));
}

export interface ApprovalState {
  /** The answer is in (or could not be had): before that nothing is relabelled. */
  loaded: boolean;
  summary: ApprovalSummary | null;
  /** The duty is on at all (for this account's eyes). */
  enabled: boolean;
  /** Would a rollout to these firewalls need an approval? false while unknown or when the duty is off. */
  requires: (hostIds?: readonly string[], area?: AreaArg) => boolean;
  refresh: () => Promise<void>;
}

export function useApprovalSummary(): ApprovalState {
  const { summary, loaded } = useStore();
  const requires = useCallback((hostIds?: readonly string[], area?: AreaArg) => approvalRequiredFor(summary, hostIds, area), [summary]);
  return useMemo(() => ({ loaded, summary, enabled: !!summary?.enabled, requires, refresh: refreshApprovals }), [loaded, summary, requires]);
}

/** The summary as the server sent it (the duty on or off) for the navigation: null until known, after a refusal, or from a server without approvals. */
export function useApprovalRaw(): { raw: ApprovalSummary | null; loaded: boolean } {
  const { raw, loaded } = useStore();
  return { raw, loaded };
}

/** The open request for an object (a badge "approval pending"), or null. Needs the summary to say the duty is on and something is open. */
export function useOpenApproval(kind: string, id: string | null | undefined): ApprovalRequest | null {
  const { open } = useStore();
  if (!id) return null;
  return open.find((r) => r.status === "open" && r.items?.some((i) => i.object_kind === kind && i.object_id === id)) ?? null;
}

/** For tests: start from nothing, stop all asking. */
export function resetApprovalStore(): void {
  generation += 1;
  store = initial();
  inflight = null;
  rerun = false;
  subscribers.clear();
  if (timer) clearInterval(timer);
  timer = null;
  if (typeof window !== "undefined") window.removeEventListener("focus", onFocus);
}
