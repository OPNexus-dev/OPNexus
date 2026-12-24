"use client";

import clsx from "clsx";
import { Activity, CheckCircle2, Layers, Network, RefreshCw, ShieldAlert } from "lucide-react";
import { ReactNode, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Badge, BadgeTone } from "@/components/ui/Badge";
import { Skeleton } from "@/components/ui/Skeleton";
import type { ActivityItem, DashboardSummary } from "@/lib/api";
import { activityStatusLabel, auditEntityLabel, auditLabel } from "@/lib/audit";
import type { UpdateRow } from "@/lib/useWallboardData";
import { alarmRows, ClusterHealth, ClusterRow, FleetSummary, fitCount, formatAgo, ProblemSummary, Severity, SEVERITIES } from "@/lib/wallboard";

type Translate = (key: string, params?: Record<string, string | number>) => string;
/** Rows of a list where the page scrolls (below 1024 px wide: phone, tablet). From there up the page fits the screen and a list shows as many rows as fit. */
const LIST_LIMIT = 6;
const WALL_QUERY = "(min-width: 1024px)";
const wallLayout = () => typeof window !== "undefined" && typeof window.matchMedia === "function" && window.matchMedia(WALL_QUERY).matches;

/**
 * A list that never scrolls: it shows the rows that fit into the room the tile leaves it and ends with "+ N more" for the rest (the lists are
 * ordered worst first, so what is cut is the least important). On a wall display (lg and up) it measures: every row is drawn once, the ones below the
 * edge are dropped before the browser paints; a new size or new data starts the measurement again. Where the page scrolls, or where nothing can be
 * measured (no layout), it shows LIST_LIMIT rows.
 */
export function FitList<T>({ items, keyOf, render, t, className, rowClassName, moreClassName }: {
  items: readonly T[];
  keyOf: (item: T) => string;
  render: (item: T) => ReactNode;
  t: Translate;
  className?: string;
  rowClassName?: string;
  moreClassName?: string;
}) {
  const box = useRef<HTMLDivElement>(null);
  const list = useRef<HTMLUListElement>(null);
  // null = measuring (all rows are drawn)
  const [limit, setLimit] = useState<number | null>(null);
  const [round, setRound] = useState(0);

  useLayoutEffect(() => { setLimit(null); }, [items, round]);
  useLayoutEffect(() => {
    if (limit !== null) return;
    const el = box.current;
    const rows = list.current ? Array.from(list.current.children).filter((c) => c.getAttribute("data-fit-row") !== null) as HTMLElement[] : [];
    const height = el?.clientHeight ?? 0;
    if (!el || !wallLayout() || height === 0) { setLimit(Math.min(items.length, LIST_LIMIT)); return; }
    const top = el.getBoundingClientRect().top;
    const reserve = 2 * (parseFloat(getComputedStyle(document.documentElement).fontSize) || 16);
    setLimit(fitCount(height, rows.map((r) => r.getBoundingClientRect().bottom - top), reserve));
  }, [limit, items.length]);
  useEffect(() => {
    const el = box.current;
    if (!el) return;
    let size = "";
    const again = () => setRound((n) => n + 1);
    const observer = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(() => {
      if (!wallLayout()) return;   // where the page scrolls, the box grows with its rows: nothing to follow
      const now = `${el.clientWidth}x${el.clientHeight}`;
      if (now !== size) { size = now; again(); }
    });
    observer?.observe(el);
    void document.fonts?.ready?.then(again);   // the web font changes row heights after the first paint
    return () => observer?.disconnect();
  }, []);

  const shown = limit === null ? items : items.slice(0, limit);
  const hidden = items.length - shown.length;
  return (
    <div ref={box} className="min-h-0 flex-1 overflow-hidden">
      <ul ref={list} className={className}>
        {shown.map((item) => <li key={keyOf(item)} data-fit-row="" className={rowClassName}>{render(item)}</li>)}
        {hidden > 0 && limit !== null && <li data-testid="wallboard-more" className={clsx("py-1 text-base text-slate-600", moreClassName)}>{t("wallboard.more", { count: hidden })}</li>}
      </ul>
    </div>
  );
}

const SEVERITY_TONE: Record<Severity, BadgeTone> = { critical: "danger", warning: "warning", info: "info" };
const HEALTH_TONE: Record<ClusterHealth, BadgeTone> = { ok: "success", degraded: "warning", noMaster: "danger", split: "danger" };

export function Tile({ title, icon: Icon, children, className }: { title: string; icon: typeof Network; children: ReactNode; className?: string }) {
  return (
    <section aria-label={title} className={clsx("flex min-h-0 min-w-0 flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white p-5 shadow-sm sm:p-6 lg:p-[1.25rem]", className)}>
      <h2 className="mb-3 flex shrink-0 items-center gap-2 text-base font-semibold uppercase tracking-wide text-slate-600 sm:text-lg lg:mb-[0.75rem] lg:text-[1.125rem]">
        <Icon size="1.25em" aria-hidden="true" className="shrink-0" />
        <span className="min-w-0 break-words">{title}</span>
      </h2>
      {children}
    </section>
  );
}

function TileSkeleton() {
  return <div className="space-y-3" aria-hidden="true"><Skeleton className="h-16" /><Skeleton className="h-8" /></div>;
}

/** The big figure of a tile: the number, and what it counts. The tone is carried by the word next to it as well, never by colour alone. */
function Figure({ value, label, tone }: { value: number | string; label: string; tone?: "ok" | "bad" | "warn" | "muted" }) {
  const color = tone === "bad" ? "text-[rgb(var(--tone-danger-text))]" : tone === "warn" ? "text-[rgb(var(--tone-warning-text))]" : tone === "ok" ? "text-[rgb(var(--tone-success-text))]" : "text-slate-900";
  return (
    <div className="min-w-0">
      <strong className={clsx("block text-5xl font-bold leading-none tabular-nums sm:text-6xl lg:text-[4.5rem]", color)}>{value}</strong>
      <span className="mt-1 block text-base text-slate-600 sm:text-lg">{label}</span>
    </div>
  );
}

const MESSAGE = "text-lg text-slate-600 lg:text-[1.25rem]";
const ROWS = "divide-y divide-slate-100";
const ROW = "py-2 text-base sm:text-lg lg:py-[0.375rem] lg:text-[1.1875rem]";
const BADGE = "shrink-0 !text-base";

export function FleetTile({ fleet, t }: { fleet: FleetSummary | null; t: Translate }) {
  return (
    <Tile title={t("wallboard.fleet.title")} icon={Network}>
      {fleet === null ? <TileSkeleton /> : fleet.total === 0 ? (
        <p className={MESSAGE}>{t("wallboard.fleet.none")}</p>
      ) : (
        <>
          <div className="flex shrink-0 flex-wrap items-end gap-x-8 gap-y-3">
            <Figure value={fleet.online} label={t("wallboard.fleet.online")} tone="ok" />
            <Figure value={fleet.offline} label={t("wallboard.fleet.offline")} tone={fleet.offline > 0 ? "bad" : "muted"} />
          </div>
          {fleet.offline > 0 && (
            <div className="mt-4 flex min-h-0 flex-1 flex-col text-lg font-medium text-[rgb(var(--tone-danger-text))] lg:text-[1.25rem]">
              <FitList items={fleet.offlineNames} keyOf={(name) => name} render={(name) => <span className="[overflow-wrap:anywhere]">{name}</span>} t={t} className="space-y-1" />
            </div>
          )}
          <p className="mt-4 shrink-0 text-base text-slate-600 lg:text-[1.125rem]">
            {fleet.disabled > 0 && <span>{t("wallboard.fleet.disabled", { count: fleet.disabled })} · </span>}
            <span className={fleet.gatewaysDown > 0 ? "font-semibold text-[rgb(var(--tone-warning-text))]" : undefined}>{t("wallboard.fleet.gatewaysDown", { count: fleet.gatewaysDown })}</span>
          </p>
        </>
      )}
    </Tile>
  );
}

export function AlarmsTile({ alarms, unavailable, t }: { alarms: ProblemSummary | null; unavailable: boolean; t: Translate }) {
  return (
    <Tile title={t("wallboard.alarms.title")} icon={ShieldAlert}>
      {unavailable ? <p className={MESSAGE}>{t("wallboard.noAccess")}</p> : alarms === null ? <TileSkeleton /> : alarms.total === 0 ? (
        <p className="flex items-center gap-3 text-2xl font-semibold text-[rgb(var(--tone-success-text))] lg:text-[1.75rem]"><CheckCircle2 size="1.25em" aria-hidden="true" className="shrink-0" />{t("wallboard.alarms.none")}</p>
      ) : (
        <>
          <div className="flex shrink-0 flex-wrap items-end gap-x-8 gap-y-3">
            {SEVERITIES.map((severity) => (
              <Figure key={severity} value={alarms.counts[severity]} label={t(`wallboard.severity.${severity}`)} tone={alarms.counts[severity] === 0 ? "muted" : severity === "critical" ? "bad" : severity === "warning" ? "warn" : undefined} />
            ))}
          </div>
          <div className="mt-4 flex min-h-0 flex-1 flex-col">
            <FitList
              items={alarmRows(t, alarms.ordered)}
              keyOf={(row) => row.key}
              t={t}
              className={ROWS}
              rowClassName={clsx(ROW, "flex items-center justify-between gap-3")}
              render={({ text, where, severity, count }) => (
                <>
                  <span className="min-w-0 [overflow-wrap:anywhere]">
                    <span className="font-semibold text-slate-900">{where}</span>{where ? " · " : ""}<span className="text-slate-700">{text}</span>
                    {count > 1 && <span className="ml-2 font-semibold text-slate-500" data-testid="alarm-count">{t("wallboard.alarms.repeated", { count })}</span>}
                  </span>
                  <Badge tone={SEVERITY_TONE[severity]} className={BADGE}>{t(`wallboard.severity.${severity}`)}</Badge>
                </>
              )}
            />
          </div>
        </>
      )}
    </Tile>
  );
}

export function ClustersTile({ clusters, t }: { clusters: ClusterRow[] | null; t: Translate }) {
  return (
    <Tile title={t("wallboard.ha.title")} icon={Layers}>
      {clusters === null ? <TileSkeleton /> : clusters.length === 0 ? <p className={MESSAGE}>{t("wallboard.ha.none")}</p> : (
        <FitList
          items={clusters}
          keyOf={(cluster) => cluster.name}
          t={t}
          className="space-y-3 lg:space-y-[0.625rem]"
          rowClassName="rounded-xl border border-slate-200 p-3 lg:px-[0.875rem] lg:py-[0.625rem]"
          render={(cluster) => (
            <>
              <div className="flex items-center justify-between gap-3">
                <span className="min-w-0 text-lg font-semibold text-slate-900 [overflow-wrap:anywhere] lg:text-[1.25rem]">{cluster.name}</span>
                <Badge tone={HEALTH_TONE[cluster.health]} className={BADGE}>{t(`wallboard.ha.health.${cluster.health}`)}</Badge>
              </div>
              {/* Each firewall of the pair is a row of its own: name on the left, its CARP role on the right (like the rows of the other tiles). */}
              <ul className="mt-2 divide-y divide-slate-100 border-t border-slate-100">
                {cluster.members.map((member) => (
                  <li key={member.id} className="flex items-center justify-between gap-3 py-1.5 text-lg text-slate-800 lg:text-[1.1875rem]">
                    <span className="min-w-0 [overflow-wrap:anywhere]">{member.name}</span>
                    {member.status === "online"
                      ? <Badge tone={member.role === "MASTER" ? "info" : member.role === "BACKUP" ? "neutral" : "warning"} className={BADGE}>{member.role ?? t("wallboard.ha.noRole")}</Badge>
                      : <Badge tone="danger" className={BADGE}>{t("wallboard.fleet.offline")}</Badge>}
                  </li>
                ))}
              </ul>
            </>
          )}
        />
      )}
    </Tile>
  );
}

export function UpdatesTile({ updates, unavailable, t }: { updates: UpdateRow[] | null; unavailable: boolean; t: Translate }) {
  // A major upgrade first: it is the bigger step, and the list may be cut.
  const ordered = useMemo(() => (updates ? [...updates].sort((a, b) => Number(b.kind === "major_update") - Number(a.kind === "major_update")) : null), [updates]);
  return (
    <Tile title={t("wallboard.updates.title")} icon={RefreshCw}>
      {unavailable ? <p className={MESSAGE}>{t("wallboard.noAccess")}</p> : ordered === null ? <TileSkeleton /> : ordered.length === 0 ? (
        <p className="flex items-center gap-3 text-xl font-semibold text-[rgb(var(--tone-success-text))] lg:text-[1.5rem]"><CheckCircle2 size="1.25em" aria-hidden="true" className="shrink-0" />{t("wallboard.updates.none")}</p>
      ) : (
        <>
          <div className="shrink-0"><Figure value={ordered.length} label={t("wallboard.updates.pending")} tone="warn" /></div>
          <div className="mt-4 flex min-h-0 flex-1 flex-col">
            <FitList
              items={ordered}
              keyOf={(row) => row.hostId}
              t={t}
              className={ROWS}
              rowClassName={clsx(ROW, "flex items-center justify-between gap-3")}
              render={(row) => (
                <>
                  <span className="min-w-0 font-semibold text-slate-900 [overflow-wrap:anywhere]">{row.hostName}</span>
                  <Badge tone={row.kind === "major_update" ? "accent" : "info"} className={BADGE}>{t(row.kind === "major_update" ? "wallboard.updates.major" : "wallboard.updates.stable")}</Badge>
                </>
              )}
            />
          </div>
        </>
      )}
    </Tile>
  );
}

export function ActivityTile({ summary, now, locale, t }: { summary: DashboardSummary | null; now: number; locale: string; t: Translate }) {
  const items: ActivityItem[] | undefined = summary?.recent_activity;
  return (
    <Tile title={t("wallboard.activity.title")} icon={Activity} className="md:col-span-2 lg:col-span-2">
      {summary === null || !items ? <TileSkeleton /> : items.length === 0 ? <p className={MESSAGE}>{t("wallboard.activity.none")}</p> : (
        <FitList
          items={items}
          keyOf={(item) => item.id}
          t={t}
          className={ROWS}
          rowClassName={ROW}
          render={(item) => (
            <>
              <div className="flex items-center justify-between gap-3">
                <span className="min-w-0 [overflow-wrap:anywhere]">
                  <span className="font-semibold text-slate-900">{auditEntityLabel(t, item.entity_name) ?? auditLabel(t, "kind", item.kind)}</span>
                  <span className="text-slate-700"> · {auditLabel(t, "action", item.action)}{item.host_name ? ` · ${item.host_name}` : ""}</span>
                </span>
                <Badge tone={item.status === "success" ? "success" : item.status === "error" ? "danger" : "neutral"} className={BADGE}>{activityStatusLabel(t, item)}</Badge>
              </div>
              <p className="mt-0.5 text-base text-slate-600">{item.actor} · {formatAgo(item.created_at, now, t, locale)}</p>
            </>
          )}
        />
      )}
    </Tile>
  );
}
