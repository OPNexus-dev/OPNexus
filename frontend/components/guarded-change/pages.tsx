"use client";

// What the sub-pages of Guarded Change share: the firewall picker, the state of one firewall in one word, the cards of
// operations that are running or need somebody, and the loading of one operation with its partners.
import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import type { BadgeTone } from "@/components/ui/Badge";
import { Card } from "@/components/ui/Card";
import { FieldGroup, Select } from "@/components/ui/Field";
import { useLanguage } from "@/components/LanguageProvider";
import { api, GuardedChangeOperation, GuardedChangeProtection, Host } from "@/lib/api";
import { GC_ROOT, newChangeHref, operationHref, setupHref } from "@/lib/guardedChangeSubpages";
import { changeLabel, Countdown, OutcomeBadges } from "./common";
import { RunProgress } from "./OperationDetail";
import { needsAttention } from "./OperationsTab";

/** A query parameter of the address (the pages are client pages; read after mount, so the server render stays empty). */
export const queryParam = (name: string) => (typeof window === "undefined" ? null : new URLSearchParams(window.location.search).get(name));

/** Where the preselection stands: still asking, or nothing ready among the firewalls asked. */
export type HostSearch = "idle" | "searching" | "none";

/** The preselection asks at most this many firewalls, a few at a time (each answer is a live read on the firewall). */
export const PRESELECT_PARALLEL = 3;
export const PRESELECT_CAP = 12;

/** The first firewall of the list (in list order) whose plugin is ready, null when none of those asked is. No further firewall
 *  is asked after a ready one has answered; an earlier one that is still open is waited for. */
export function firstReadyHost(ids: string[], isReady: (id: string) => Promise<boolean>, stopped: () => boolean): Promise<string | null> {
  const asked = ids.slice(0, PRESELECT_CAP);
  return new Promise(resolve => {
    const answers: (boolean | undefined)[] = [];
    let next = 0, found = false, done = false;
    function finish(id: string | null) { done = true; resolve(id); }
    function settle() {
      for (let i = 0; i < asked.length; i++) {
        if (answers[i] === undefined) return;
        if (answers[i]) return finish(asked[i]);
      }
      finish(null);
    }
    function ask() {
      if (done || found || stopped() || next >= asked.length) return;
      const i = next++;
      void isReady(asked[i]).catch(() => false).then(ok => {
        answers[i] = ok;
        if (ok) found = true;
        if (!done) settle();
        ask();
      });
    }
    if (!asked.length) return finish(null);
    for (let n = 0; n < PRESELECT_PARALLEL; n++) ask();
  });
}

/** The firewall a Guarded Change form starts with: the one the address names (`wanted`, else ?host=), else the first one that is
 *  ready, else none. What the person picks in the meantime stays: a late answer never replaces it. */
export function useHostChoice(hosts: Host[] | null, wanted?: string | null) {
  const [hostId, setHostId] = useState("");
  const [search, setSearch] = useState<HostSearch>("idle");
  const picked = useRef(false);
  useEffect(() => {
    if (!hosts?.length || picked.current) return;
    const want = wanted ?? queryParam("host");
    if (want && hosts.some(h => h.id === want)) { setHostId(want); return; }
    let live = true;
    const stopped = () => !live || picked.current;
    setSearch("searching");
    void firstReadyHost(hosts.map(h => h.id), id => api.guardedChangeCapability(id).then(c => c.supported), stopped).then(id => {
      if (stopped()) return;
      if (id) setHostId(id);
      setSearch(id ? "idle" : "none");
    });
    return () => { live = false; };
  }, [hosts, wanted]);
  const pick = (id: string) => { picked.current = true; setHostId(id); setSearch("idle"); };
  return { hostId, search, pick };
}

export function HostPicker({ hosts, value, onChange, search = "idle" }: { hosts: Host[]; value: string; onChange: (id: string) => void; search?: HostSearch }) {
  const { t } = useLanguage();
  return <div className="space-y-2">
    <div className="w-full sm:w-72"><FieldGroup label={t("guarded_change.firewall")}>
      <Select value={value} onChange={e => onChange(e.target.value)}>
        {!value && hosts.length > 0 && <option value="" disabled>{t(search === "searching" ? "guarded_change.preselect.searching" : "guarded_change.preselect.choose")}</option>}
        {hosts.map(h => <option key={h.id} value={h.id}>{h.name}</option>)}</Select></FieldGroup></div>
    {search === "none" && <p role="status" data-testid="gc-none-ready" className="rounded-lg bg-amber-50 p-3 text-sm text-amber-900">
      {hosts.length > PRESELECT_CAP ? t("guarded_change.preselect.noneOfFirst", { count: PRESELECT_CAP }) : t("guarded_change.preselect.none")}{" "}
      <Link className="underline" href={GC_ROOT}>{t("guarded_change.preselect.overview")}</Link></p>}
  </div>;
}

export type HostStateKey = "loading" | "attention" | "running" | "locked" | "not_installed" | "no_right" | "unreachable" | "too_old" | "unsupported" | "blocked" | "basic" | "full" | "unknown";

export interface HostState { key: HostStateKey; tone: BadgeTone; href: string; action: "view" | "install" | "check" | "change" | null }

/** One firewall on the start page: its state in one word and the one thing to do about it. An open operation comes first,
 *  a lock is never hidden behind a plugin question. */
export function hostState(hostId: string, p: GuardedChangeProtection | null | undefined, ops: GuardedChangeOperation[]): HostState {
  const mine = ops.filter(o => o.host_id === hostId);
  const bad = mine.find(o => needsAttention(o));
  if (bad) return { key: "attention", tone: "danger", href: operationHref(bad.id), action: "view" };
  const running = mine.find(o => o.state !== "done");
  if (running) return { key: "running", tone: "accent", href: operationHref(running.id), action: "view" };
  if (p === undefined) return { key: "loading", tone: "neutral", href: setupHref(hostId), action: null };
  if (p === null) return { key: "unknown", tone: "neutral", href: setupHref(hostId), action: "check" };
  if (p.locked) return { key: "locked", tone: "danger", href: setupHref(hostId), action: "view" };
  if (p.plugin === "not_installed") return { key: "not_installed", tone: "neutral", href: setupHref(hostId, "install"), action: "install" };
  if (p.plugin !== "ready") return { key: p.plugin, tone: "warning", href: setupHref(hostId), action: "check" };
  if (p.full.possible) return { key: "full", tone: "success", href: newChangeHref(hostId), action: "change" };
  if (p.basic.possible) return { key: "basic", tone: "success", href: newChangeHref(hostId), action: "change" };
  return { key: "blocked", tone: "warning", href: setupHref(hostId), action: "check" };
}

/** The protection state of several firewalls, a few at a time (each one is asked on the firewall itself). */
export function useProtections(hostIds: string[]): Record<string, GuardedChangeProtection | null> {
  const [found, setFound] = useState<Record<string, GuardedChangeProtection | null>>({});
  useEffect(() => {
    let live = true;
    const waiting = [...hostIds];
    async function worker() {
      for (let id = waiting.shift(); id && live; id = waiting.shift()) {
        const p = await api.guardedChangeProtection(id).catch(() => null);
        if (live) setFound(f => ({ ...f, [id as string]: p }));
      }
    }
    void Promise.all([0, 1, 2, 3].map(worker));
    return () => { live = false; };
  }, [hostIds.join()]);
  return found;
}

/** What is running or needs somebody, one card each with the way to the operation. */
export function ActiveOperations({ ops }: { ops: GuardedChangeOperation[] }) {
  const { t, ts } = useLanguage();
  const open = ops.filter(o => o.state !== "done" || needsAttention(o));
  return <>{open.map(o => {
    const bad = needsAttention(o);
    return <Card key={o.id} className={`space-y-2 p-4 ${bad ? "border-red-300" : "border-sky-300"}`} data-testid="gc-active">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="min-w-0 break-words font-semibold text-slate-800">{bad ? t("guarded_change.ui.needsAttention") : t("guarded_change.ui.runningNow")}: {o.host_name} · {changeLabel(o.change, t)}</p>
        <span className="flex flex-wrap items-center gap-3"><OutcomeBadges op={o} />
          {!bad && o.deadline_at && <span className="text-sm text-slate-600"><Countdown until={o.deadline_at} /></span>}
          <Link href={operationHref(o.id)} className="inline-flex items-center rounded-lg bg-brand-500 px-3 py-2 text-sm font-medium text-white hover:bg-brand-600">
            {t(o.state === "awaiting_keep" ? "guarded_change.basic.decide" : "guarded_change.basic.view")}</Link></span>
      </div>
      {!bad && <RunProgress op={o} />}
      {bad && o.message && <p className="text-sm text-slate-600">{ts(o.message)}</p>}
    </Card>;
  })}</>;
}

/** The operations list, refreshed every two seconds while something runs (the state machine runs in the backend). */
export function useOperations(onError?: (e: unknown) => void): GuardedChangeOperation[] | null {
  const [ops, setOps] = useState<GuardedChangeOperation[] | null>(null);
  useEffect(() => { api.guardedChangeOperations().then(setOps).catch(e => { setOps([]); onError?.(e); }); }, []);
  const active = (ops ?? []).some(o => o.state !== "done");
  useEffect(() => {
    if (!active) return;
    const id = setInterval(() => { api.guardedChangeOperations().then(setOps).catch(() => { /* the next round */ }); }, 2000);
    return () => clearInterval(id);
  }, [active]);
  return ops;
}

/** One operation in full, and with it the others of its rollout (a CARP pair is shown together). */
export function useOperation(id: string) {
  const { errorMessage } = useLanguage();
  const [ops, setOps] = useState<GuardedChangeOperation[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [round, setRound] = useState(0);
  useEffect(() => { setOps(null); setError(null); }, [id]);
  useEffect(() => {
    let live = true;
    (async () => {
      try {
        const first = await api.guardedChangeOperation(id);
        let all = [first];
        if (first.rollout_id) {
          const others = (await api.guardedChangeOperations()).filter(o => o.rollout_id === first.rollout_id && o.id !== first.id);
          all = [first, ...await Promise.all(others.map(o => api.guardedChangeOperation(o.id)))].sort((a, b) => (a.rollout_step ?? 0) - (b.rollout_step ?? 0));
        }
        if (live) { setOps(all); setError(null); }
      } catch (e) { if (live) setError(errorMessage(e, "guarded_change.loadFailed")); }
    })();
    return () => { live = false; };
  }, [id, round]);
  const active = (ops ?? []).some(o => o.state !== "done");
  useEffect(() => {
    if (!active) return;
    const timer = setInterval(() => setRound(n => n + 1), 2000);
    return () => clearInterval(timer);
  }, [active]);
  return { ops, error, reload: () => setRound(n => n + 1) };
}
