"use client";

import clsx from "clsx";
import { ArrowLeft, Maximize2, Minimize2, Moon, Sun, WifiOff } from "lucide-react";
import Link from "next/link";
import { useEffect, useMemo, useRef, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { useTheme } from "@/components/ThemeProvider";
import { ActivityTile, AlarmsTile, ClustersTile, FleetTile, UpdatesTile } from "@/components/WallboardTiles";
import { usePermitted } from "@/lib/usePermissions";
import { useWallboardData } from "@/lib/useWallboardData";
import { freshness, summarizeClusters, summarizeFleet, summarizeProblems, WALLBOARD_FAST_MS } from "@/lib/wallboard";

const controlClass = "inline-flex h-11 min-w-11 items-center justify-center gap-2 rounded-xl border border-slate-200 px-3 text-base font-medium text-slate-700 transition-colors hover:bg-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500";

/** The clock ticks every few seconds; the page takes the time from it, so the ages ("5 min ago") and the freshness check move on without a read. */
function Clock({ locale, onTick }: { locale: string; onTick: (now: number) => void }) {
  const [now, setNow] = useState<number | null>(null);
  useEffect(() => {
    const tick = () => { const n = Date.now(); setNow(n); onTick(n); };
    tick();
    const timer = setInterval(tick, 5000);
    return () => clearInterval(timer);
  }, [onTick]);
  return <time dateTime={now ? new Date(now).toISOString() : undefined} className="text-3xl font-semibold tabular-nums text-slate-900 sm:text-4xl lg:text-[2.5rem]">{now ? new Date(now).toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" }) : "--:--"}</time>;
}

/** Wallboard / NOC view (A14): read-only, full screen, refreshes itself. The sign-in stays required: it is a page of the app, not a public link. */
export default function WallboardPage() {
  const { t, locale } = useLanguage();
  const { setTheme } = useTheme();
  const mayHosts = usePermitted("hosts.read");
  const mayProblems = usePermitted("notifications.read");
  const mayMaintenance = usePermitted("maintenance.read");
  const mayAudit = usePermitted("audit.read");
  // Nothing is asked until the account is known to hold hosts.read (the summary needs it); then only what its role may read.
  const data = useWallboardData(mayHosts === true ? mayProblems : null, mayHosts === true ? mayMaintenance : null);
  const [now, setNow] = useState(() => Date.now());
  const [fullscreen, setFullscreen] = useState(false);
  const [canFullscreen, setCanFullscreen] = useState(false);

  useEffect(() => {
    setCanFullscreen(!!document.fullscreenEnabled);
    const onChange = () => setFullscreen(!!document.fullscreenElement);
    document.addEventListener("fullscreenchange", onChange);
    return () => document.removeEventListener("fullscreenchange", onChange);
  }, []);

  const fleet = useMemo(() => (data.summary ? summarizeFleet(data.summary.hosts) : null), [data.summary]);
  const clusters = useMemo(() => (data.summary ? summarizeClusters(data.summary.hosts) : null), [data.summary]);
  const alarms = useMemo(() => (data.problems && mayProblems !== false ? summarizeProblems(data.problems) : null), [data.problems, mayProblems]);
  const state = freshness(data.lastOkAt, now, WALLBOARD_FAST_MS);
  const lastTime = data.lastOkAt ? new Date(data.lastOkAt).toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit", second: "2-digit" }) : null;

  // From 1024 px wide up the wallboard fits the screen; its text scales with the screen (globals.css, html.wallboard-active) and only here.
  useEffect(() => {
    document.documentElement.classList.add("wallboard-active");
    return () => document.documentElement.classList.remove("wallboard-active");
  }, []);

  // Screen readers hear the change between fresh and old data, not every refresh: the visible status line is no live region, this one is.
  const [announcement, setAnnouncement] = useState("");
  const wasOld = useRef(false);
  const lastTimeRef = useRef(lastTime);
  lastTimeRef.current = lastTime;
  const old = state === "stale" || (state === "never" && data.failures > 0);
  useEffect(() => {
    if (old) { wasOld.current = true; setAnnouncement(state === "stale" ? t("wallboard.stale", { time: lastTimeRef.current ?? "" }) : t("wallboard.neverLoaded")); }
    else if (wasOld.current && state === "fresh") { wasOld.current = false; setAnnouncement(t("wallboard.recovered")); }
  // t is a new function on every render in some providers: only the change of state is announced
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [old, state]);

  function toggleTheme() {
    setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
  }
  function toggleFullscreen() {
    if (document.fullscreenElement) void document.exitFullscreen();
    else void document.documentElement.requestFullscreen().catch(() => {});
  }

  if (mayHosts === false || data.forbidden) {
    return (
      <div className="mx-auto max-w-xl px-4 py-24 text-center">
        <h1 className="mb-3 text-2xl font-semibold text-slate-900">{t("wallboard.title")}</h1>
        <p className="text-slate-600">{t("wallboard.noAccessAll")}</p>
        <Link href="/dashboard" className="touch-link mt-4 text-sky-700 hover:underline">{t("wallboard.back")}</Link>
      </div>
    );
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col bg-slate-50 px-4 py-4 sm:px-8 sm:py-6 lg:px-[1.5rem] lg:py-[1.25rem]">
      <header className="mb-4 flex shrink-0 flex-wrap items-center justify-between gap-x-6 gap-y-3 sm:mb-6 lg:mb-[1rem]">
        <div className="flex min-w-0 items-center gap-4">
          <Clock locale={locale} onTick={setNow} />
          <h1 className="min-w-0 text-xl font-semibold text-slate-700 sm:text-2xl lg:text-[1.75rem]">{t("wallboard.title")}</h1>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <p data-testid="wallboard-freshness" className="inline-flex items-center gap-2 px-3 py-2 text-base font-medium text-slate-600 lg:text-[1.125rem]">
            {lastTime ? t("wallboard.updatedAt", { time: lastTime }) : old ? t("wallboard.neverLoaded") : t("wallboard.loading")}
          </p>
          <button type="button" onClick={toggleTheme} className={controlClass} aria-label={`${t("wallboard.theme")}: ${t("wallboard.toggleTheme")}`} title={t("wallboard.toggleTheme")}>
            <Moon size="1.25em" aria-hidden="true" className="[[data-theme=dark]_&]:hidden" />
            <Sun size="1.25em" aria-hidden="true" className="hidden [[data-theme=dark]_&]:block" />
            <span className="sr-only sm:not-sr-only">{t("wallboard.theme")}</span>
          </button>
          {canFullscreen && (
            <button type="button" onClick={toggleFullscreen} className={controlClass} aria-pressed={fullscreen} aria-label={t("wallboard.fullscreen")} title={t("wallboard.fullscreen")}>
              {fullscreen ? <Minimize2 size="1.25em" aria-hidden="true" /> : <Maximize2 size="1.25em" aria-hidden="true" />}
            </button>
          )}
          <Link href="/dashboard" className={controlClass}>
            <ArrowLeft size="1.25em" aria-hidden="true" />
            <span>{t("wallboard.back")}</span>
          </Link>
        </div>
      </header>

      {/* Only the change between fresh and old data is announced (not every refresh). The banner below is what the eye sees. */}
      <div role="status" aria-live="polite" data-testid="wallboard-live" className="sr-only">{announcement}</div>
      {old && (
        <div data-testid="wallboard-stale" className="mb-4 flex shrink-0 items-center justify-center gap-3 rounded-xl border border-[rgb(var(--tone-danger-border))] bg-[rgb(var(--tone-danger-bg))] px-6 py-3 text-center text-xl font-bold text-[rgb(var(--tone-danger-text))] lg:mb-[1rem] lg:text-[1.75rem]">
          <WifiOff size="1.25em" aria-hidden="true" className="shrink-0" />
          <span>{state === "stale" ? t("wallboard.stale", { time: lastTime ?? "" }) : t("wallboard.neverLoaded")}</span>
        </div>
      )}

      {/* The numbers stay while the data is old, but dimmed: an old all-clear must not look like a current one. */}
      <div data-stale={old ? "true" : undefined} className={clsx(
        "grid min-h-0 flex-1 grid-cols-1 gap-4 transition-opacity sm:gap-6 md:grid-cols-2 lg:grid-cols-3 lg:grid-rows-[minmax(0,5fr)_minmax(0,4fr)] lg:gap-[1.25rem]",
        old && "opacity-40 saturate-50"
      )}>
        <FleetTile fleet={fleet} t={t} />
        <AlarmsTile alarms={alarms} unavailable={mayProblems === false} t={t} />
        <ClustersTile clusters={clusters} t={t} />
        <UpdatesTile updates={data.updates} unavailable={mayMaintenance === false} t={t} />
        {mayAudit !== false && <ActivityTile summary={data.summary} now={now} locale={locale} t={t} />}
      </div>
    </div>
  );
}
