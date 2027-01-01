"use client";

import clsx from "clsx";
import { ChevronDown, Timer } from "lucide-react";
import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";

import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { useConfirm } from "@/components/ui/Confirm";
import { useToast } from "@/components/ui/Toast";
import { api, PendingConfirmation } from "@/lib/api";
import { announce, DECIDED_EVENT, WRITE_EVENT } from "@/lib/pendingConfirmations";
import { clock } from "@/lib/proxy";

const IDLE_MS = 15_000;
const OPEN_MS = 4000;
/** What this component puts in front of the tab title, so it can take it away again. */
const TITLE_PREFIX = /^\d+:\d\d \(\d+\) · /;

const keyOf = (item: PendingConfirmation) => `${item.kind}:${item.id}`;

/**
 * "Changes are waiting for your confirmation" on every page (1.48 A1), with the time that is left, also in the tab title.
 * One line: how many, how long, keep or take back. The list of what it is opens only on request.
 * This part only asks; the bar itself (with its dialog and messages) exists while something is waiting.
 */
export function PendingConfirmBar() {
  const [items, setItems] = useState<PendingConfirmation[]>([]);
  const offset = useRef(0);      // server time minus browser time: the clock of this computer may be wrong
  const keys = useRef<string[]>([]);
  const asking = useRef(0);

  const load = useCallback(async () => {
    const turn = ++asking.current;
    try {
      const view = await api.pendingConfirmations();
      if (turn !== asking.current || !Array.isArray(view?.items)) return;      // a newer question is under way
      offset.current = Date.parse(view.now) - Date.now();
      const next = view.items.map(keyOf);
      const gone = keys.current.some((key) => !next.includes(key));
      keys.current = next;
      setItems(view.items);
      if (gone) announce(DECIDED_EVENT);
    } catch {}      // not reachable right now: keep what is shown, the clock goes on
  }, []);

  const waiting = items.length > 0;
  useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), waiting ? OPEN_MS : IDLE_MS);
    return () => clearInterval(timer);
  }, [load, waiting]);

  useEffect(() => {
    let soon: ReturnType<typeof setTimeout> | undefined;
    const listen = () => { clearTimeout(soon); soon = setTimeout(() => void load(), 250); };
    window.addEventListener(WRITE_EVENT, listen);
    return () => { clearTimeout(soon); window.removeEventListener(WRITE_EVENT, listen); };
  }, [load]);

  return waiting ? <Bar items={items} offset={offset.current} reload={load} /> : null;
}

function Bar({ items, offset, reload }: { items: PendingConfirmation[]; offset: number; reload: () => Promise<void> }) {
  const { t, errorMessage } = useLanguage();
  const confirmAction = useConfirm();
  const toast = useToast();
  const [now, setNow] = useState(() => Date.now());
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const tick = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(tick);
  }, []);

  const secondsLeft = (item: PendingConfirmation) => Math.max(0, Math.round((Date.parse(item.deadline) - now - offset) / 1000));
  const running = items.filter((item) => secondsLeft(item) > 0);
  const soonest = running.length ? Math.min(...running.map(secondsLeft)) : 0;

  useEffect(() => {
    document.title = `${clock(soonest)} (${items.length}) · ${document.title.replace(TITLE_PREFIX, "")}`;
  });
  useEffect(() => () => { document.title = document.title.replace(TITLE_PREFIX, ""); }, []);

  const confirmable = running.filter((item) => item.confirm_path);
  const revertable = running.filter((item) => item.revert_path);
  // A guarded change that is still working is listed, but nobody is asked for anything: it is not "waiting for you".
  const asking = items.filter((item) => item.kind !== "guarded_change");
  // Only guarded changes to keep: the buttons say what they say on their page ("Keep", "Undo").
  const keepOnly = (list: PendingConfirmation[]) => list.length > 0 && list.every((item) => item.kind === "guarded_change_keep");
  const confirmLabel = (list: PendingConfirmation[]) => t(keepOnly(list) ? "guarded_change.basic.keep" : list.length > 1 ? "pendingBar.confirmAll" : "pendingBar.confirm");
  const revertLabel = (list: PendingConfirmation[]) => t(keepOnly(list) ? "guarded_change.basic.undo" : list.length > 1 ? "pendingBar.revertAll" : "pendingBar.revert");

  async function send(paths: string[]): Promise<boolean> {
    setBusy(true);
    let failed: unknown;
    // One after the other: each call takes the same lock on the server anyway, and one that fails must not hide the others.
    for (const path of paths) {
      try {
        await api.decidePending(path);
      } catch (error) {
        failed = error;
      }
    }
    await reload();
    setBusy(false);
    if (failed) toast.show(errorMessage(failed, "common.requestFailed"), "danger", 10000);
    return !failed;
  }

  async function confirm(list: PendingConfirmation[]) {
    await send(list.map((item) => item.confirm_path as string));
  }

  async function revert(list: PendingConfirmation[]) {
    const names = list.map((item) => item.name).slice(0, 5).join(", ") + (list.length > 5 ? " …" : "");
    if (!(await confirmAction(t("pendingBar.askRevert", { names }), { danger: true, confirmLabel: revertLabel(list.slice(0, 1)) }))) return;
    if (await send(list.map((item) => item.revert_path as string))) toast.show(t("pendingBar.revertStarted"), "success");
  }

  return (
    <div role="region" aria-label={t("pendingBar.label")} className="sticky top-0 z-40 border-b border-[rgb(var(--tone-warning-border))] bg-[rgb(var(--tone-warning-bg))] text-[rgb(var(--tone-warning-text))] print:hidden">
      <div className="mx-auto flex max-w-[120rem] flex-wrap items-center gap-x-4 gap-y-2 px-4 py-2 text-sm sm:px-6">
        <p role="status" className="flex min-w-0 items-center gap-2 font-medium">
          <Timer size={16} className="shrink-0" aria-hidden="true" />
          <span>{asking.length ? t("pendingBar.summary", { n: asking.length }) : t("pendingBar.summaryGuarded", { n: items.length })}</span>
        </p>
        {/* Outside the live region: a screen reader must not read every second. */}
        <span className="tabular-nums">{running.length ? t("pendingBar.left", { time: clock(soonest) }) : t(asking.length ? "pendingBar.expired" : "pendingBar.guardedExpired")}</span>
        <button type="button" className="touch-link inline-flex items-center gap-1 underline" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
          {t("pendingBar.details")}<ChevronDown size={14} aria-hidden="true" className={clsx(open && "rotate-180")} />
        </button>
        <div className="ml-auto flex flex-wrap items-center gap-2">
          {revertable.length > 0 && <Button variant="outline" disabled={busy} onClick={() => void revert(revertable)}>{revertLabel(revertable)}</Button>}
          {confirmable.length > 0 && <Button disabled={busy} onClick={() => void confirm(confirmable)}>{confirmLabel(confirmable)}</Button>}
        </div>
      </div>
      {open && (
        <ul className="mx-auto max-h-64 max-w-[120rem] divide-y divide-[rgb(var(--tone-warning-border))] overflow-y-auto border-t border-[rgb(var(--tone-warning-border))] px-4 text-sm sm:px-6">
          {items.map((item) => {
            const left = secondsLeft(item);
            return (
              <li key={keyOf(item)} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2">
                <Link href={item.link} className="touch-link min-w-0 break-words font-medium underline">{item.name}</Link>
                <span className="min-w-0 break-words text-xs">{t(`pendingBar.kind.${item.kind}`)} · {item.hosts.join(", ")}</span>
                <span className="ml-auto tabular-nums text-xs">{left > 0 ? clock(left) : t(item.kind === "guarded_change" ? "pendingBar.guardedExpired" : "pendingBar.expired")}</span>
                {left > 0 && items.length > 1 && item.revert_path && <Button variant="ghost" disabled={busy} onClick={() => void revert([item])}>{revertLabel([item])}</Button>}
                {left > 0 && items.length > 1 && item.confirm_path && <Button variant="outline" disabled={busy} onClick={() => void confirm([item])}>{confirmLabel([item])}</Button>}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
