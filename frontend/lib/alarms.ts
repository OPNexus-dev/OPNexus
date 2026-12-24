import type { NotificationProblem } from "@/lib/api";

// Acknowledging and muting alarms (1.46). The server decides everything (what may be muted, the limit of seven days); this is only
// what the dialogs offer and how a row is described.

/** How long a mute may run, in hours. The server refuses more than 168 (seven days) and never accepts "until further notice". */
export const MUTE_HOURS = [1, 4, 24, 72, 168] as const;
export const DEFAULT_MUTE_HOURS = 4;

export type AlarmMarks = { acknowledged: boolean; mutedUntil: string | null };

/** What to mark on an alarm row: acknowledged by someone, and/or muted until a time. A muted alarm is still in the list. */
export function alarmMarks(problem: Pick<NotificationProblem, "acknowledged_at" | "muted_until" | "mutable">): AlarmMarks {
  return {
    acknowledged: Boolean(problem.acknowledged_at),
    mutedUntil: problem.mutable === false ? null : (problem.muted_until ?? null),
  };
}

/** The "mute this firewall" action is offered when the alarm names a firewall and its kind may be muted at all. */
export function canMute(problem: Pick<NotificationProblem, "host_id" | "mutable">): boolean {
  return Boolean(problem.host_id) && problem.mutable !== false;
}

/** Short local date and time of a server timestamp, in the interface language. */
export function whenText(iso: string, locale: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(locale, { dateStyle: "short", timeStyle: "short" });
}

const ISO_TIME = /\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})/g;

/** A server sentence with its ISO 8601 time values (the server sends a time as a value, not in a date format of its own) written as short local date and time in the interface language. */
export function localizeTimes(text: string, locale: string): string {
  return text.replace(ISO_TIME, (iso) => whenText(iso, locale));
}
