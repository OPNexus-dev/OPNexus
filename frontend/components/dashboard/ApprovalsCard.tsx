"use client";

import { ClipboardCheck } from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/Badge";
import { Skeleton } from "@/components/ui/Skeleton";
import { useLanguage } from "@/components/LanguageProvider";
import { useSummaryText } from "@/components/ApprovalBits";
import { api, ApprovalRequest } from "@/lib/api";
import { useApprovalRaw } from "@/lib/approval";
import { usePermissions } from "@/lib/usePermissions";
import { QuietLine, SectionCard } from "./parts";

const SHOWN = 5;

/**
 * Open approvals (1.47, A-15, off ab Werk): the numbers from the shared summary and the oldest open requests with a link. Its own data
 * (`GET /api/approvals?status=open`, right approvals.read); mounted only while the card is shown and the right is held, so a hidden or locked card asks nothing.
 * The server lists the newest first and at most a hundred; the five oldest of those are shown.
 */
export function ApprovalsCard() {
  const { t, locale } = useLanguage();
  const summaryText = useSummaryText();
  const { raw } = useApprovalRaw();
  const held = usePermissions();
  const [open, setOpen] = useState<ApprovalRequest[] | null>(null);

  useEffect(() => {
    let active = true;
    api.listApprovals({ status: "open", limit: 100 }).then((rows) => { if (active) setOpen(Array.isArray(rows) ? rows : []); }).catch(() => { if (active) setOpen([]); });
    return () => { active = false; };
    // The shared summary is re-read every minute: when its counters move, the list below is read again so the line "N open" and the badge never disagree.
  }, [raw?.open, raw?.waiting_for_me]);

  const decides = held.permissions.has("approvals.decide");
  const oldest = [...(open ?? [])].sort((a, b) => a.requested_at.localeCompare(b.requested_at)).slice(0, SHOWN);
  return (
    <SectionCard id="approvals-card" title={t("dashboard.cards.approvals")} icon={ClipboardCheck}>
      {open === null ? (
        <Skeleton className="h-10" />
      ) : open.length === 0 ? (
        <QuietLine text={raw && !raw.enabled ? t("dashboard.approvals.off") : t("dashboard.approvals.none")} />
      ) : (
        <>
          <p className="mb-2 flex flex-wrap items-center gap-2 text-sm text-slate-600">
            <span>{t("dashboard.approvals.open", { count: open.length })}</span>
            {raw && (decides ? <Badge tone="warning">{t("dashboard.approvals.waitingForMe", { count: raw.waiting_for_me })}</Badge> : <Badge tone="neutral">{t("dashboard.approvals.mine", { count: raw.mine_open })}</Badge>)}
          </p>
          <ul className="divide-y divide-slate-100">
            {oldest.map((request) => (
              <li key={request.id} className="py-2 text-sm">
                <Link href={`/approvals/${request.id}`} className="touch-pad flex items-center justify-between gap-3 hover:underline">
                  <span className="min-w-0 truncate font-medium text-slate-900">{summaryText(request)}</span>
                  <span className="shrink-0 text-xs text-slate-500">{request.requested_by_name} · {new Date(request.requested_at).toLocaleDateString(locale)}</span>
                </Link>
              </li>
            ))}
          </ul>
          <Link href="/approvals" className="touch-link mt-3 inline-block text-sm text-sky-700 hover:underline">{t("dashboard.approvals.viewAll")}</Link>
        </>
      )}
    </SectionCard>
  );
}
