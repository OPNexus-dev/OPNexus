/**
 * Shortens a long value in the MIDDLE ("fe80::1234:56ff:fe78:9abc" -> "fe80::1234…e78:9abc"), so two long IPv6 addresses stay
 * distinguishable by their ends (cutting at the end made different addresses look the same). Short values are returned unchanged.
 */
export function shortenMiddle(value: string, max = 22): string {
  if (value.length <= max) return value;
  const keep = max - 1;
  const head = Math.ceil(keep * 0.55);
  const tail = keep - head;
  return `${value.slice(0, head)}…${value.slice(value.length - tail)}`;
}

/**
 * The one way a point in time is written in lists, history and status lines: "20 Dec 2026, 10:52" / "20.12.2026, 10:52" (medium date, short time, in the language's
 * locale). Before, a status line used this and a list used the browser's default ("20/12/2026, 10:45:36"), two formats for the same kind of fact on one page.
 */
export function formatDateTime(value: string | number | Date | null | undefined, locale: string): string {
  if (value === null || value === undefined || value === "") return "—";
  const date = value instanceof Date ? value : new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString(locale, { dateStyle: "medium", timeStyle: "short" });
}
