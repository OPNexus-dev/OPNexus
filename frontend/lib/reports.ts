// Scheduled reports by e-mail (1.47, A-8): the types of the answers and the little logic of the pages. The server decides everything (who may plan what, the rights that are checked again
// at every send, the rhythm); this only labels and orders. There is no PDF on the server: "Print as PDF" is the print view of the report page.

export type ReportKind = "changes" | "security" | "recertification" | "baselines";
export const REPORT_KINDS: readonly ReportKind[] = ["changes", "security", "recertification", "baselines"];
export type Cadence = "daily" | "weekly" | "monthly";
export const CADENCES: readonly Cadence[] = ["daily", "weekly", "monthly"];
export type SendStatus = "sending" | "sent" | "skipped" | "failed";

export interface ReportSchedule {
  id: string;
  name: string;
  kind: ReportKind;
  cadence: Cadence;
  /** 0 = Monday (weekly). */
  weekday: number | null;
  /** 1..28 (monthly). */
  day_of_month: number | null;
  hour_utc: number;
  recipients: string[];
  language: "en" | "de";
  group_id: string | null;
  group_name: string | null;
  enabled: boolean;
  /** The account whose rights are checked at the next send (the one that planned or changed it last). */
  planned_by: string;
  next_run_at: string;
  last_run_at: string | null;
  last_status: SendStatus | null;
  /** A code (creator_no_permission, recipient_not_allowed, group_gone, feature_off, smtp_not_configured, send_failed, interrupted, build_failed, creator_gone) or null. */
  last_reason: string | null;
  version: string;
}

export interface ReportKindInfo { kind: ReportKind; right: string; allowed: boolean }

export interface ReportSchedules {
  items: ReportSchedule[];
  kinds: ReportKindInfo[];
  smtp_configured: boolean;
  /** The notification recipients; empty for an account that may neither read the notification settings nor write settings. */
  known_recipients: string[];
  /** The account may type any address (settings.write) and pick a device group. */
  may_enter_recipients: boolean;
  groups: { id: string; name: string }[];
  max_schedules: number;
  max_recipients: number;
}

export interface ReportScheduleWrite {
  name: string;
  kind: ReportKind;
  cadence: Cadence;
  weekday: number | null;
  day_of_month: number | null;
  hour_utc: number;
  recipients: string[];
  language: "en" | "de";
  group_id: string | null;
  enabled: boolean;
  expected_version?: string;
}

export interface ReportBrief { id: string; name: string; kind: ReportKind; next_run_at: string; last_status: SendStatus | null; last_reason: string | null }
export interface ReportSummary { total: number; enabled: number; problems: number; next: ReportBrief[]; problem_items: ReportBrief[] }

/** The reasons a send did not happen that have their own sentence (`reports.reason.<code>`); anything else shows the generic one. */
export const KNOWN_REASONS = ["creator_gone", "creator_no_permission", "recipient_not_allowed", "group_gone", "feature_off", "smtp_not_configured", "send_failed", "interrupted", "build_failed"] as const;

export function reasonKey(code: string | null | undefined): string {
  return (KNOWN_REASONS as readonly string[]).includes(code ?? "") ? (code as string) : "send_failed";
}

/** The recipients of the form: one per line, comma or semicolon; empty entries dropped, lower case, no duplicates (the server checks the form of an address). */
export function parseRecipients(text: string): string[] {
  const out: string[] = [];
  for (const part of text.split(/[\n,;]+/)) {
    const value = part.trim().toLowerCase();
    if (value && !out.includes(value)) out.push(value);
  }
  return out;
}

/** A schedule as a form value: what a new one starts with. */
export function emptySchedule(kind: ReportKind): ReportScheduleWrite {
  return { name: "", kind, cadence: "weekly", weekday: 0, day_of_month: null, hour_utc: 6, recipients: [], language: "en", group_id: null, enabled: true };
}

/** The fields a rhythm needs, whatever the cadence was before (a weekday only for weekly, a day of the month only for monthly). */
export function withCadence(value: ReportScheduleWrite, cadence: Cadence): ReportScheduleWrite {
  return { ...value, cadence, weekday: cadence === "weekly" ? value.weekday ?? 0 : null, day_of_month: cadence === "monthly" ? value.day_of_month ?? 1 : null };
}

/** The name of a weekday (0 = Monday) in the language of the page. */
export function weekdayName(locale: string, weekday: number): string {
  return new Date(Date.UTC(2024, 0, 1 + weekday)).toLocaleDateString(locale, { weekday: "long", timeZone: "UTC" });
}

export const hourText = (hour: number): string => `${String(hour).padStart(2, "0")}:00 UTC`;
