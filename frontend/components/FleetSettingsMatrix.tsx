"use client";

import { formatDateTime } from "@/lib/format";
import clsx from "clsx";
import { Fragment } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { PermissionLockNotice } from "@/components/ui/PermissionLockNotice";
import { RowActions } from "@/components/ui/RowActions";
import { ScrollCard } from "@/components/ui/ScrollCard";
import { InfoTip } from "@/components/ui/Tooltip";
import { FleetHost, FleetRow, FleetArea, clusterSpans, isDeviating, isStale } from "@/lib/fleetSettings";
import { hostsWithEntry, readOnlyReason, rolloutKeyOfRow } from "@/lib/settingRollout";
import { formatAgo } from "@/lib/wallboard";
import { Rocket, Trash2 } from "lucide-react";

type T = (key: string, params?: Record<string, string | number>) => string;

/** The label of a row: a fixed row from the catalog, a named row (tunable, user, ...) by its name. While presentation mode is on, user names are not shown. */
export function rowLabel(row: FleetRow, t: T, masked = false): string {
  if (row.kind === "setting") return t(`fleetSettings.rows.${row.key.replace(".", "_")}`);
  return masked && row.kind === "user" ? t("fleetSettings.kinds.user") : (row.name ?? row.key);
}

function Muted({ children }: { children: string }) {
  return <span className="text-slate-500">{children}</span>;
}

/** One value of one cell. `null` = the firewall does not have the entry. */
function CellValue({ row, value, masked }: { row: FleetRow; value: string | null; masked: boolean }) {
  const { t } = useLanguage();
  if (value === null) return <Muted>{row.type === "tunable" ? t("fleetSettings.values.default") : t("fleetSettings.values.absent")}</Muted>;
  if (row.type === "bool") return <span>{value === "on" ? t("fleetSettings.values.on") : t("fleetSettings.values.off")}</span>;
  if (row.type === "state") {
    if (row.kind === "category") return <span>{t("fleetSettings.values.present")}</span>;
    return <span>{value === "on" ? t("fleetSettings.values.enabled") : t("fleetSettings.values.disabled")}</span>;
  }
  if (row.type === "account") {
    const [state, factor] = value.split("|");
    return (
      <span className="inline-flex flex-wrap items-center gap-1">
        <span>{state === "disabled" ? t("fleetSettings.values.disabled") : t("fleetSettings.values.enabled")}</span>
        {factor === "2fa" && <Badge tone="info">{t("fleetSettings.values.twoFactor")}</Badge>}
      </span>
    );
  }
  if (row.kind === "group" && masked) return <span>{t("fleetSettings.values.members", { n: value ? value.split(", ").length : 0 })}</span>;
  if (value === "") return <Muted>{row.kind === "group" ? t("fleetSettings.values.noMembers") : t("fleetSettings.values.notSet")}</Muted>;
  return <span className="break-words font-mono text-[0.8125rem]">{value}</span>;
}

function Cell({ row, host, masked }: { row: FleetRow; host: FleetHost; masked: boolean }) {
  const { t } = useLanguage();
  if (host.backup.state !== "ok") return <td className="px-3 py-2 align-top"><Muted>{host.backup.state === "none" ? t("fleetSettings.cell.none") : t("fleetSettings.cell.unreadable")}</Muted></td>;
  const deviating = isDeviating(row, host.id);
  return (
    <td className={clsx("min-w-[9rem] max-w-[18rem] px-3 py-2 align-top", deviating && "bg-[rgb(var(--tone-warning-bg))] text-[rgb(var(--tone-warning-text))]")} data-deviating={deviating ? "true" : undefined}>
      {deviating && (
        <>
          <span aria-hidden="true" className="mr-1 font-semibold">≠</span>
          <span className="sr-only">{t("fleetSettings.cell.differs")}: </span>
        </>
      )}
      <CellValue row={row} value={row.cells[host.id] ?? null} masked={masked} />
    </td>
  );
}

function readOnlyId(row: FleetRow): string {
  return `readonly-${row.key.replace(/[^a-zA-Z0-9_-]/g, "_")}`;
}

/** The reason a row is display only, when it is worth saying (a fixed row without a note is just a value to compare). */
function shownReason(row: FleetRow): "cron" | "accounts" | "categories" | "logging_general" | null {
  const reason = readOnlyReason(row);   // a row with a note (Guarded Change, management path) already says it in its own words
  return reason === "cron" || reason === "accounts" || reason === "categories" || reason === "logging_general" ? reason : null;
}

/** The two things a person can do with a row of a tunable or a log target (1.47, A-13); every other row says in words why it is display only. */
function RowRollout({ row, onRollout }: { row: FleetRow; onRollout?: (row: FleetRow, mode: "apply" | "remove") => void }) {
  const { t } = useLanguage();
  const lacksPrepare = useMissingPermission("hosts.prepare");
  const reason = shownReason(row);
  if (reason) return <p id={readOnlyId(row)} className="basis-full text-xs text-slate-500" data-testid={`row-readonly-${reason}`}>{t(`fleetSettings.readonly.${reason}`)}</p>;
  if (!onRollout || !rolloutKeyOfRow(row)) return null;
  const present = hostsWithEntry(row).length > 0;
  return (
    <PermissionLock missing={lacksPrepare} text={t("settingRollout.lockPrepare")}>
      <RowActions visible={2} actions={[
        { key: "apply", label: t("fleetSettings.rollout.apply", { name: row.name ?? row.key }), icon: Rocket, onSelect: () => onRollout(row, "apply"), disabled: !!lacksPrepare },
        ...(present ? [{ key: "remove", label: t("fleetSettings.rollout.remove", { name: row.name ?? row.key }), icon: Trash2, onSelect: () => onRollout(row, "remove"), disabled: !!lacksPrepare }] : []),
      ]} />
    </PermissionLock>
  );
}

/**
 * Width of the sticky first column ("Setting"). Below 768 px (phone) it is narrow (7 to 8.75 rem = 112 to 140 px, the text wraps anywhere) so the firewall
 * columns stay reachable in a 350 px scroller; before, 22 rem (352 px) covered the whole scroller (S2-B2). From 768 px it keeps its old width.
 */
export const FIRST_COLUMN = "min-w-[7rem] max-w-[8.75rem] [overflow-wrap:anywhere] md:min-w-[14rem] md:max-w-[22rem] md:[overflow-wrap:normal]";

export function FleetSettingsMatrix({ hosts, rows, areas, referenceId, lockedAccounts, masked, onRollout }: {
  hosts: FleetHost[]; rows: FleetRow[]; areas: readonly FleetArea[]; referenceId: string | null; lockedAccounts: boolean; masked: boolean;
  onRollout?: (row: FleetRow, mode: "apply" | "remove") => void;
}) {
  const { t, locale } = useLanguage();
  const now = Date.now();
  const spans = clusterSpans(hosts);
  const anyCluster = spans.some((s) => s.cluster !== null);
  const columns = hosts.length + 1;
  return (
    <ScrollCard hintPosition="top">
      <table className="w-full min-w-max border-collapse text-left text-sm">
        <caption className="sr-only">{t("fleetSettings.caption")}</caption>
        <thead className="border-b border-slate-200 text-xs text-slate-600">
          {anyCluster && (
            <tr>
              <th rowSpan={2} scope="col" className={`sticky left-0 z-20 ${FIRST_COLUMN} bg-[rgb(var(--surface))] px-3 py-2 align-bottom font-medium`}>{t("fleetSettings.column.setting")}</th>
              {spans.map((span, i) => (
                <th key={i} colSpan={span.count} scope="colgroup" className="border-l border-slate-200 px-3 py-1.5 text-left font-medium">
                  {span.cluster ?? t("fleetSettings.firewalls.single")}
                </th>
              ))}
            </tr>
          )}
          <tr>
            {!anyCluster && <th scope="col" className={`sticky left-0 z-20 ${FIRST_COLUMN} bg-[rgb(var(--surface))] px-3 py-2 font-medium`}>{t("fleetSettings.column.setting")}</th>}
            {hosts.map((host) => (
              <th key={host.id} scope="col" className="min-w-[9rem] max-w-[18rem] border-l border-slate-200 px-3 py-2 align-bottom font-medium">
                <div className="flex items-center gap-1.5">
                  <span className="truncate text-sm font-semibold text-slate-800" title={host.name}>{host.name}</span>
                  {host.id === referenceId && <Badge tone="accent">{t("fleetSettings.reference.badge")}</Badge>}
                </div>
                <div className={clsx("font-normal", isStale(host.backup.at, now) ? "text-[rgb(var(--tone-warning-text))]" : "text-slate-500")}
                  title={host.backup.at ? `${t("fleetSettings.backup.date", { date: formatDateTime(host.backup.at, locale) })}${isStale(host.backup.at, now) ? ` – ${t("fleetSettings.backup.stale")}` : ""}` : undefined}>
                  {host.backup.state === "none" ? t("fleetSettings.backup.none")
                    : host.backup.state === "unreadable" ? t("fleetSettings.backup.unreadable")
                    : t("fleetSettings.backup.asOf", { ago: formatAgo(host.backup.at ?? "", now, t, locale) })}
                </div>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {areas.map((area) => {
            const inArea = rows.filter((row) => row.area === area);
            const lockedHere = area === "accounts" && lockedAccounts;
            if (inArea.length === 0 && !lockedHere) return null;
            return (
              <Fragment key={area}>
                <tr>
                  <th scope="colgroup" colSpan={columns} className="sticky left-0 border-y border-slate-200 bg-slate-50 px-3 py-1.5 text-left text-xs font-semibold uppercase tracking-wide text-slate-600">
                    {t(`fleetSettings.areas.${area}`)}
                  </th>
                </tr>
                {lockedHere && (
                  <tr>
                    <td colSpan={columns} className="p-3">
                      <div className="sticky left-3 w-[min(36rem,calc(100vw-4rem))]">
                        <PermissionLockNotice permission="hosts.accounts" permissionName={t("fleetSettings.locked.permissionName")} what={t("fleetSettings.locked.what")} />
                      </div>
                    </td>
                  </tr>
                )}
                {inArea.map((row) => (
                  <tr key={row.key} className="border-b border-slate-100 last:border-0">
                    <th scope="row" aria-describedby={shownReason(row) ? readOnlyId(row) : undefined} className={`sticky left-0 z-10 ${FIRST_COLUMN} bg-[rgb(var(--surface))] px-3 py-2 text-left align-top font-normal text-slate-800`}>
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                        <span className={clsx("min-w-0 [overflow-wrap:anywhere]", row.kind !== "setting" && "font-mono text-xs md:text-[0.8125rem]")}>{rowLabel(row, t, masked)}</span>
                        {row.kind === "group" && <Badge>{t("fleetSettings.kinds.group")}</Badge>}
                        {row.note && (
                          <span className="inline-flex items-center gap-1 text-xs text-slate-500">
                            {t("fleetSettings.notes.label")}
                            <InfoTip text={t(`fleetSettings.notes.${row.note}`)} size={14} />
                          </span>
                        )}
                        <RowRollout row={row} onRollout={onRollout} />
                      </div>
                    </th>
                    {hosts.map((host) => <Cell key={host.id} row={row} host={host} masked={masked} />)}
                  </tr>
                ))}
              </Fragment>
            );
          })}
        </tbody>
      </table>
    </ScrollCard>
  );
}
