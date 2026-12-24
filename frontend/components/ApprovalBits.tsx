"use client";

import { useEffect, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import type { ApprovalRequest, ApprovalResult, ApprovalStatus } from "@/lib/api";
import { deploymentsOf, isSecretTicket, refusedByFirewall, secondsUntil, takenBackAutomatically, STATUS_TONE, summaryKey } from "@/lib/approvalView";

/** The state of a request as a badge. The words come from the catalog (`approvals.status.*`), the colour from the shared tones. */
export function ApprovalStatusBadge({ status, routeKey, result }: { status: ApprovalStatus; routeKey?: string; result?: ApprovalResult }) {
  const { t } = useLanguage();
  // RV27: approved and rolled out, but a firewall refused the change: a green "Rolled out" next to the red error banner would be wrong.
  if (status === "executed" && refusedByFirewall(deploymentsOf(result))) return <Badge tone="danger">{t("approvals.status.executedWithError")}</Badge>;
  // The request was approved and rolled out, but the change was not confirmed in time and the firewall took it back: "Rolled out" (green) would be wrong now.
  if (status === "executed" && takenBackAutomatically(deploymentsOf(result))) return <Badge tone="warning">{t("approvals.status.takenBack")}</Badge>;
  // A ticket for a secret action is granted, not rolled out: "Rolled out" would be wrong, and the action itself may still be refused later (U1).
  if (status === "executed" && routeKey && isSecretTicket(routeKey)) return <Badge tone="success">{t("approvals.status.ticketGranted")}</Badge>;
  return <Badge tone={STATUS_TONE[status] ?? "neutral"}>{t(`approvals.status.${status}`)}</Badge>;
}

/** The line of a request in lists and titles: the server sends a code and parameters, the sentence is written here (no prose in the database). */
export function useSummaryText(): (request: Pick<ApprovalRequest, "summary" | "route_key">) => string {
  const { t } = useLanguage();
  return (request) => {
    const { key, params } = summaryKey(request);
    const text = t(key, params);
    // A kind this front end does not know yet: still a readable line, never a bare key.
    return text === key ? t("approvals.summary.generic", { route: request.route_key }) : text;
  };
}

/** A clock that ticks for the pages that show a countdown. */
export function useNow(intervalMs = 1000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(id);
  }, [intervalMs]);
  return now;
}

/** "2 h 5 min", "12 min", "less than a minute". */
export function useDuration(): (seconds: number) => string {
  const { t } = useLanguage();
  return (seconds) => {
    if (seconds < 60) return t("approvals.duration.lessThanMinute");
    const days = Math.floor(seconds / 86400);
    const hours = Math.floor((seconds % 86400) / 3600);
    const minutes = Math.floor((seconds % 3600) / 60);
    if (days > 0) return t("approvals.duration.daysHours", { days, hours });
    if (hours > 0) return t("approvals.duration.hoursMinutes", { hours, minutes });
    return t("approvals.duration.minutes", { minutes });
  };
}

/** "expires in 3 h 10 min" for an open request, the date for anything that is over. Ticks once a minute. */
export function ApprovalExpiry({ request }: { request: Pick<ApprovalRequest, "status" | "expires_at"> }) {
  const { t, locale } = useLanguage();
  const now = useNow(30_000);
  const duration = useDuration();
  const date = new Date(request.expires_at).toLocaleString(locale);
  if (request.status !== "open") return <span>{date}</span>;
  const left = secondsUntil(request.expires_at, now);
  if (left === null) return <span>{date}</span>;
  if (left === 0) return <span>{t("approvals.expires.passed")}</span>;
  return <time dateTime={request.expires_at} title={date}>{t("approvals.expires.in", { time: duration(left) })}</time>;
}
