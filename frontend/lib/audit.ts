import type { BadgeTone } from "@/components/ui/Badge";

/** Colour of an audit result/step state. The text always comes with the colour, so this never carries meaning alone. */
export function auditTone(status: string): BadgeTone {
  switch (status) {
    case "success":
      return "success";
    case "error":
    case "revert_failed":
    case "denied":
    case "rejected":
      return "danger";
    case "pending":
    case "starting":
    case "submitted":
    case "interrupted":
    case "unknown":
      return "warning";
    case "reverted":
    case "removed":
    case "acknowledged":
      return "info";
    default:
      return "neutral"; // requested, accepted
  }
}

/** Start of a "last 24 hours / 7 days / 30 days" range as an ISO string; "" for no limit. */
export function sinceFor(range: string, now: Date = new Date()): string {
  const days = range === "24h" ? 1 : range === "7d" ? 7 : range === "30d" ? 30 : 0;
  return days ? new Date(now.getTime() - days * 86_400_000).toISOString() : "";
}

/** Kinds the audit list and the change report can be filtered by (the middleware's `kind` values). */
export const AUDIT_KINDS = ["rule","rule_cleanup","alias","port_forward","one_to_one","outbound_nat","host","user","role","auth","backup","ipsec_tunnel","openvpn_instance","wireguard_tunnel","certificate","acme","notification","gui_access","system"];

/** `YYYY-MM-DD` of a date in the browser's time zone (what a date input holds). */
export function dateInputValue(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}

/** Start (00:00) or end (23:59:59.999) of the day a date input holds, in the browser's time zone, as an ISO string; "" for no date. */
export function dayBoundary(value: string, edge: "start" | "end"): string {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return "";
  const date = new Date(`${value}T${edge === "start" ? "00:00:00.000" : "23:59:59.999"}`);
  return Number.isNaN(date.getTime()) ? "" : date.toISOString();
}
