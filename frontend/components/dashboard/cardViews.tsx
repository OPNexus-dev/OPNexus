"use client";

import { Activity, CheckCircle2, ClipboardCheck, ClipboardList, Globe, Layers, Network, ShieldAlert } from "lucide-react";
import { ComponentType } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { DashboardSummary } from "@/lib/api";
import { useApprovalRaw } from "@/lib/approval";
import { usePermissions } from "@/lib/usePermissions";
import { ActivityCard } from "./ActivityCard";
import { ApprovalsCard } from "./ApprovalsCard";
import { BaselineDriftCard } from "./BaselineDriftCard";
import { FleetCard } from "./FleetCard";
import { GatewaysCard } from "./GatewaysCard";
import { PendingCard } from "./PendingCard";
import { PostureCard } from "./PostureCard";
import { ReportsDueCard } from "./ReportsDueCard";
import { SummaryTile } from "./parts";
import { WarningsCard, warningCount } from "./WarningsCard";
import { WarningsData } from "./useWarnings";

/** What a card or a tile gets from the page: the summary (one call, shared) and the shared warnings data. Cards with data of their own ignore both. */
export interface ViewProps {
  summary: DashboardSummary | null;
  warnings: WarningsData;
  /** The key is in the other row as well (a tile points to its card only when that card is on the page). */
  cardShown: (key: string) => boolean;
}

type View = ComponentType<ViewProps>;

/** The cards by key. A key is here only when its component is; the catalog (`lib/dashboardCards.ts`) says which of them are offered. */
export const CARD_VIEWS: Record<string, View> = {
  fleet: ({ summary }) => <FleetCard summary={summary} />,
  gateways: ({ summary }) => <GatewaysCard summary={summary} />,
  posture: () => <PostureCard />,
  pending: ({ summary }) => <PendingCard summary={summary} />,
  warnings: ({ warnings }) => <WarningsCard warnings={warnings} />,
  activity: ({ summary }) => <ActivityCard summary={summary} />,
  approvals: () => <ApprovalsCard />,
  baseline_drift: () => <BaselineDriftCard />,
  reports_due: () => <ReportsDueCard />,
};

/** The icon of a card (for the locked row and the customize list). */
export const CARD_ICONS: Record<string, typeof Network> = {
  fleet: Layers, gateways: Globe, posture: ShieldAlert, pending: ClipboardList, warnings: ShieldAlert, activity: Activity, approvals: ClipboardCheck,
  baseline_drift: Layers, reports_due: ClipboardList,
};

function ApprovalsTile() {
  const { t } = useLanguage();
  const { raw } = useApprovalRaw();
  const held = usePermissions();
  const decides = held.permissions.has("approvals.decide");
  const value = raw ? Math.max(0, decides ? raw.waiting_for_me : raw.mine_open) : 0;
  return <SummaryTile label={decides ? t("dashboard.approvals.tileWaiting") : t("dashboard.approvals.tileMine")} value={value} icon={ClipboardCheck} tone="bg-flame-50 text-flame-700" href="/approvals" />;
}

export const TILE_VIEWS: Record<string, View> = {
  hosts: ({ summary }) => <TileHosts summary={summary} />,
  online: ({ summary }) => <TileOnline summary={summary} />,
  pending: ({ summary, cardShown }) => <TilePending summary={summary} link={cardShown("pending")} />,
  warnings: ({ warnings, cardShown }) => <TileWarnings warnings={warnings} link={cardShown("warnings")} />,
  approvals: () => <ApprovalsTile />,
};

function TileHosts({ summary }: { summary: DashboardSummary | null }) {
  const { t } = useLanguage();
  return <SummaryTile label={t("dashboard.managedHosts")} value={summary?.hosts.length ?? 0} icon={Network} tone="bg-slate-100 text-slate-600" href="/hosts" />;
}

function TileOnline({ summary }: { summary: DashboardSummary | null }) {
  const { t } = useLanguage();
  return <SummaryTile label={t("dashboard.online")} value={(summary?.hosts ?? []).filter((h) => h.status === "online").length} icon={CheckCircle2} tone="bg-emerald-50 text-emerald-700" href="/hosts" />;
}

function TilePending({ summary, link }: { summary: DashboardSummary | null; link: boolean }) {
  const { t } = useLanguage();
  return <SummaryTile label={t("dashboard.pendingActions")} value={summary?.pending_actions.length ?? 0} icon={ClipboardList} tone="bg-flame-50 text-flame-700" href={link ? "#pending-actions" : undefined} />;
}

function TileWarnings({ warnings, link }: { warnings: WarningsData; link: boolean }) {
  const { t } = useLanguage();
  const { loading, unknown, count } = warningCount(warnings);
  // "–" while the lists load or when they could not be read: a 0 would read as "all quiet"
  return <SummaryTile label={t("dashboard.securityWarnings")} value={loading || unknown ? "–" : count} icon={ShieldAlert} tone="bg-red-50 text-red-700" href={link ? "#security-warnings" : undefined} />;
}
