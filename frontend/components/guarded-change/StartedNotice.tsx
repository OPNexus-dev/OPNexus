"use client";

// What a dialog says after a guarded start. With tests the firewall decides by itself; with basic protection a person has to
// press "Keep" within the deadline - said here, and the two buttons appear here, because the bar at the top of the page lies
// behind the open dialog.
import Link from "next/link";
import { useEffect, useState } from "react";
import { Button } from "@/components/ui/Button";
import { useLanguage } from "@/components/LanguageProvider";
import { api, GuardedChangeOperation } from "@/lib/api";
import { historyHref, operationHref } from "@/lib/guardedChangeSubpages";
import { Countdown, resultKind } from "./common";

const EVERY_MS = 2000;

export function StartedNotice({ opId, rolloutId, basic, text, className = "" }: {
  opId?: string; rolloutId?: string; basic: boolean;
  /** what is said when nobody has to press anything (with tests, or continuing after the access check) */
  text: string; className?: string }) {
  const { t, errorMessage } = useLanguage();
  const [ops, setOps] = useState<GuardedChangeOperation[]>([]);
  const [over, setOver] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [round, setRound] = useState(0);
  const [decided, setDecided] = useState<Record<string, "keep" | "undo">>({});      // what was pressed here, per operation
  useEffect(() => {
    if (!basic) return;
    let live = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    async function look() {
      let finished = false;
      try {
        // the rollout first: between two of its firewalls there is no running operation, only a running rollout
        const rollout = rolloutId ? (await api.guardedChangeRollouts()).find(r => r.id === rolloutId) : undefined;
        const mine = (await api.guardedChangeOperations()).filter(o => rolloutId ? o.rollout_id === rolloutId : o.id === opId);
        if (!live) return;
        setOps(mine);
        finished = mine.length > 0 && mine.every(o => o.state === "done") && (!rolloutId || (!!rollout && rollout.status !== "running"));
        setOver(finished);
      } catch { /* the next round */ }
      if (live && !finished) timer = setTimeout(look, EVERY_MS);
    }
    void look();
    return () => { live = false; clearTimeout(timer); };
  }, [basic, opId, rolloutId, round]);
  async function decide(action: (id: string) => Promise<unknown>, id: string, choice: "keep" | "undo", fallback: string) {
    setBusy(true); setMsg(null);
    try { await action(id); setDecided(d => ({ ...d, [id]: choice })); setRound(n => n + 1); } catch (e) { setMsg(errorMessage(e, fallback)); } finally { setBusy(false); }
  }
  const waiting = basic ? ops.find(o => o.state === "awaiting_keep" && !decided[o.id]) : undefined;
  // The decision is made (here, or in the bar at the top) and the result is not there yet: never ask for "Keep" again in between.
  const closing = over ? undefined : ops.find(o => o.state === "aborting" || o.state === "confirming" || (!!decided[o.id] && o.state !== "done"));
  const undoing = !over && (Object.values(decided).includes("undo") || closing?.state === "aborting");
  const last = over ? ops.find(o => resultKind(o) !== "kept") ?? ops[0] : undefined;
  const follow = <Link className="font-medium text-sky-700 underline" href={opId ? operationHref(opId) : historyHref()}>{t("guarded_change.guarded.follow")}</Link>;
  if (waiting) return <div role="status" className={`space-y-2 rounded-xl border-2 border-sky-400 bg-sky-50 p-3 text-sm ${className}`} data-testid="gc-started-keep">
    <p className="font-semibold text-slate-900">{t("guarded_change.guarded.keepNow", { host: waiting.host_name })} {waiting.deadline_at && <span className="whitespace-nowrap tabular-nums"><Countdown until={waiting.deadline_at} /></span>}</p>
    <div className="flex flex-wrap gap-2">
      <Button onClick={() => decide(api.guardedChangeKeep, waiting.id, "keep", "guarded_change.basic.keepFailed")} loading={busy} disabled={busy}>{t("guarded_change.basic.keep")}</Button>
      <Button variant="outline" onClick={() => decide(api.guardedChangeAbort, waiting.id, "undo", "guarded_change.abortFailed")} disabled={busy}>{t("guarded_change.basic.undo")}</Button>
    </div>
    {msg && <p role="alert" className="text-red-600">{msg}</p>}
  </div>;
  return <p role="status" className={`rounded-lg bg-emerald-50 p-3 text-sm text-emerald-800 ${className}`}>
    {last ? t(`guarded_change.result_.${resultKind(last)}`) : !basic ? text : undoing ? t("guarded_change.guarded.undoing") : closing ? t("guarded_change.guarded.keeping") : t(rolloutId ? "guarded_change.guarded.startedBasicRollout" : "guarded_change.guarded.startedBasic")}
    {" "}{follow}
    {msg && <span role="alert" className="block text-red-600">{msg}</span>}
  </p>;
}
