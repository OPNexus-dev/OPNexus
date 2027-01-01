// Logic of the wallboard (A14, 1.46): what the tiles count and when the screen says its data is old. Pure functions, no network:
// the page (app/wallboard/page.tsx) fetches with the same read calls the dashboard uses and hands the answers over.
import type { DashboardHost, NotificationProblem } from "@/lib/api";

/** How often each part is read. The dashboard summary and the alarm list are cheap database reads; the update check asks every
 *  firewall itself, so it runs rarely and one firewall at a time. */
export const WALLBOARD_FAST_MS = 20_000;
export const WALLBOARD_UPDATES_MS = 10 * 60_000;
/** The retry delay doubles with every failed read, up to this, so a backend that is restarting is not hammered and an old screen heals itself. */
export const WALLBOARD_MAX_BACKOFF_MS = 60_000;
/** After this many missed refreshes the screen says the data is old (a wall display must never show an outdated all-clear). */
export const WALLBOARD_STALE_AFTER_MISSES = 3;
/** A read that has not answered after this long counts as failed (the same path as an error 500: numbers stay, growing pauses, a red banner after about a minute). */
export const WALLBOARD_REQUEST_TIMEOUT_MS = 15_000;

export type Severity = "critical" | "warning" | "info";
export const SEVERITIES: readonly Severity[] = ["critical", "warning", "info"];

// There is no severity in the alarm itself; the wallboard sorts the types into three levels. "critical": traffic or protection is at risk
// right now or a safety net failed; "warning": needs a look soon; "info": a reminder. Unknown (new) types count as "warning".
const SEVERITY_BY_TYPE: Record<string, Severity> = {
  host_offline: "critical", revert_failed: "critical", carp_split_brain: "critical", ha_split_brain: "critical", carp_auto_revert_failed: "critical",
  gateway_down: "critical", ha_standby_down: "critical", ha_agent_down: "critical", server_disk: "critical", rollout_start_failed: "critical",
  kea_ha_partner: "critical", dhcp_pool_exhausted: "critical", setting_api_damaged: "critical", proxy_change_failed: "critical", proxy_change_reverted: "warning",
  guarded_change_attention: "critical",
  baseline_drift: "warning", report_not_sent: "warning", cert_expiry: "warning", rule_drift: "warning", nat_drift: "warning", network_drift: "warning", maintenance_unknown: "warning", fleet_job_attention: "warning",
  scheduled_maintenance_failed: "warning", backup_stale: "warning", backup_offsite_failed: "warning", git_export_failed: "warning", compliance_finding: "warning",
  resource_threshold: "warning", service_down: "warning", api_rights_missing: "warning", rollout_paused: "warning",
  ha_replication_lag: "warning", ha_slot_retention: "warning", ha_sync_stale: "warning", network_batch_partial: "warning", approvals_disabled: "warning",
  blocklist_expiry: "warning",
  approval_pending: "info", alarm_muted: "info", rule_review_due: "info", rule_expiring: "info", rule_expiry_problem: "info",
};

/** The level of an open alarm. A certificate that has already expired is critical, one that merely expires soon is a warning. */
export function problemSeverity(problem: Pick<NotificationProblem, "problem_type" | "context">): Severity {
  if (problem.problem_type === "cert_expiry" && problem.context?.status === "expired") return "critical";
  return SEVERITY_BY_TYPE[problem.problem_type] ?? "warning";
}

/** Whether the type has its own level (the catalog test pins this against the labels). */
export function knownProblemTypes(): string[] {
  return Object.keys(SEVERITY_BY_TYPE);
}

/** Text key of an alarm type; a type the wallboard does not know yet reads "Alarm" rather than a raw key. */
export function problemLabelKey(type: string): string {
  return type in SEVERITY_BY_TYPE ? `wallboard.problem.${type}` : "wallboard.problem.other";
}


type Translate = (key: string, params?: Record<string, string | number>) => string;

/** The line of an open alarm on the wallboard: the label of its type, and for the approval duty WHAT was weakened (a duty that lost kinds of change is not "switched off",
 *  and the kinds are named). */
export function problemText(t: Translate, problem: Pick<NotificationProblem, "problem_type" | "context">): string {
  const context = problem.context ?? {};
  if (problem.problem_type === "approvals_disabled" && context.switched_off === false) {
    const areas = Array.isArray(context.areas_removed) ? context.areas_removed.filter((a): a is string => typeof a === "string") : [];
    const codes = Array.isArray(context.weakened) ? context.weakened.filter((c): c is string => typeof c === "string" && c !== "areas_removed") : [];
    const parts = [
      ...(areas.length === 0 ? [] : areas.length <= 2 ? areas.map((a) => t(`approvals.settings.area.${a}`)) : [t("wallboard.weakened.areasMany", { count: areas.length })]),
      ...codes.map((c) => t(`wallboard.weakened.${c}`)).filter((text, i) => text !== `wallboard.weakened.${codes[i]}`),     // a code nobody wrote a text for is left out, never shown raw
    ];
    const label = t("wallboard.problem.approvals_weakened");
    return parts.length === 0 ? label : `${label}: ${parts.join(", ")}`;
  }
  return t(problemLabelKey(problem.problem_type));
}

export interface AlarmRow { key: string; problem: NotificationProblem; severity: Severity; text: string; where: string; count: number }

/** The open alarms as rows: alarms that read the same (same text, same firewall or cluster, same level) are ONE row with a count, the newest first
 *  (eleven "Approval duty switched off" are one line, not six lines and "+ 5 more"). */
export function alarmRows(t: Translate, ordered: ProblemSummary["ordered"]): AlarmRow[] {
  const rows: AlarmRow[] = [];
  const seen = new Map<string, AlarmRow>();
  for (const { problem, severity } of ordered) {
    const where = String(problem.context?.host_name ?? problem.context?.cluster_name ?? "");
    const text = problemText(t, problem);
    const key = `${severity}|${where}|${text}`;
    const row = seen.get(key);
    if (row) { row.count += 1; continue; }
    const created = { key: `${key}|${problem.id}`, problem, severity, text, where, count: 1 };
    seen.set(key, created);
    rows.push(created);
  }
  return rows;
}

export interface ProblemSummary {
  counts: Record<Severity, number>;
  total: number;
  /** Open alarms, worst first, then newest first. */
  ordered: { problem: NotificationProblem; severity: Severity }[];
}

export function summarizeProblems(problems: readonly NotificationProblem[]): ProblemSummary {
  const counts: Record<Severity, number> = { critical: 0, warning: 0, info: 0 };
  const rank: Record<Severity, number> = { critical: 0, warning: 1, info: 2 };
  const ordered = problems
    .filter((p) => p.status === "open")
    .map((problem) => ({ problem, severity: problemSeverity(problem) }));
  for (const { severity } of ordered) counts[severity] += 1;
  ordered.sort((a, b) => rank[a.severity] - rank[b.severity] || Date.parse(b.problem.last_seen_at) - Date.parse(a.problem.last_seen_at));
  return { counts, total: ordered.length, ordered };
}

export interface FleetSummary {
  total: number;
  online: number;
  offline: number;
  disabled: number;
  offlineNames: string[];
  /** Gateways of reachable firewalls that are down or degraded (the dashboard's gateway card, as one number). A gateway that an admin switched off
   *  on purpose ("forced_down") is NOT counted: it is no failure, and OPNexus does not raise an alarm for it either (gateway_health_service, test_monitoring_alerts). */
  gatewaysDown: number;
}

export function summarizeFleet(hosts: readonly DashboardHost[]): FleetSummary {
  const out: FleetSummary = { total: hosts.length, online: 0, offline: 0, disabled: 0, offlineNames: [], gatewaysDown: 0 };
  for (const host of hosts) {
    if (host.status === "online") out.online += 1;
    else if (host.status === "offline") { out.offline += 1; out.offlineNames.push(host.name); }
    else out.disabled += 1;
    for (const gateway of host.gateways ?? []) if (gateway.state === "offline" || gateway.state === "degraded") out.gatewaysDown += 1;
  }
  return out;
}

/** How many rows of a list fit in a box of a fixed height. `bottoms` are the bottom edges of the rows (px from the top of the box), `reserve` is the height of
 *  the "+ N more" line. If every row fits, all are shown; otherwise as many as fit above the "+ N more" line. Never negative, never more than there are. */
export function fitCount(boxHeight: number, bottoms: readonly number[], reserve: number): number {
  const total = bottoms.length;
  if (total === 0) return 0;
  if (bottoms[total - 1] <= boxHeight) return total;
  let n = 0;
  while (n < total && bottoms[n] <= boxHeight - reserve) n += 1;
  return n;
}

export type ClusterHealth = "ok" | "degraded" | "split" | "noMaster";
export interface ClusterRow {
  name: string;
  health: ClusterHealth;
  members: { id: string; name: string; role: string | null; status: DashboardHost["status"] }[];
}

/** One row per HA pair (hosts that share a cluster name). "ok": exactly one MASTER and every member reachable; "degraded": a member is
 *  not reachable; "split": two or more MASTER (a split brain); "noMaster": nobody is MASTER. Split brain outranks the rest. */
export function summarizeClusters(hosts: readonly DashboardHost[]): ClusterRow[] {
  const byName = new Map<string, DashboardHost[]>();
  for (const host of hosts) {
    if (!host.cluster_name) continue;
    byName.set(host.cluster_name, [...(byName.get(host.cluster_name) ?? []), host]);
  }
  const rows: ClusterRow[] = [];
  for (const [name, members] of byName) {
    const masters = members.filter((m) => m.status === "online" && m.carp_status === "MASTER").length;
    const unreachable = members.some((m) => m.status !== "online");
    const health: ClusterHealth = masters > 1 ? "split" : masters === 0 ? "noMaster" : unreachable ? "degraded" : "ok";
    rows.push({
      name,
      health,
      members: members.map((m) => ({ id: m.id, name: m.name, role: m.carp_status, status: m.status })),
    });
  }
  const rank: Record<ClusterHealth, number> = { split: 0, noMaster: 1, degraded: 2, ok: 3 };
  return rows.sort((a, b) => rank[a.health] - rank[b.health] || a.name.localeCompare(b.name));
}

export type Freshness = "fresh" | "stale" | "never";

/** Is the data on screen current? `lastOkAt` is when a complete read last succeeded. Old = more than N refresh periods ago. */
export function freshness(lastOkAt: number | null, now: number, periodMs = WALLBOARD_FAST_MS): Freshness {
  if (lastOkAt === null) return "never";
  return now - lastOkAt > periodMs * WALLBOARD_STALE_AFTER_MISSES ? "stale" : "fresh";
}

/** Delay before the next read: the normal period after a success, doubling with each failure in a row, capped. */
export function nextDelay(failuresInARow: number, periodMs = WALLBOARD_FAST_MS): number {
  if (failuresInARow <= 0) return periodMs;
  return Math.min(WALLBOARD_MAX_BACKOFF_MS, periodMs * 2 ** Math.min(failuresInARow, 6));
}

/** "Only the server's no ends the session": a 401 sends the browser to the sign-in page, everything else (network, 5xx, 403 of one part) keeps it. */
export function isSessionEnd(error: unknown): boolean {
  return !!error && typeof error === "object" && "status" in error && (error as { status: unknown }).status === 401;
}

/** Sign-in sends the browser back here: the page is not an open redirect, only these paths are taken. */
export const AFTER_LOGIN_KEY = "opnexus-after-login";
export const AFTER_LOGIN_ALLOWED: readonly string[] = ["/wallboard"];
/** Remember where to come back to after signing in (only a path of the list). Used by the wallboard when its session ends and by the auth gate when the
 *  wallboard is opened without a session (a display that restarts after the cookie expired, P12 N3). */
export function rememberAfterLogin(path: string | null | undefined): void {
  if (!path || !AFTER_LOGIN_ALLOWED.includes(path)) return;
  try { sessionStorage.setItem(AFTER_LOGIN_KEY, path); } catch { /* the sign-in then lands on the dashboard */ }
}
export function afterLoginTarget(stored: string | null | undefined): string {
  return stored && AFTER_LOGIN_ALLOWED.includes(stored) ? stored : "/dashboard";
}

/** "just now", "5 min ago", "3 hr ago", then the date. */
export function formatAgo(iso: string, now: number, t: Translate, locale: string): string {
  const minutes = Math.round((now - Date.parse(iso)) / 60000);
  if (!Number.isFinite(minutes)) return "";
  if (minutes < 1) return t("dashboard.justNow");
  if (minutes < 60) return t("dashboard.minutesAgo", { count: minutes });
  const hours = Math.round(minutes / 60);
  if (hours < 24) return t("dashboard.hoursAgo", { count: hours });
  return new Date(iso).toLocaleDateString(locale);
}
