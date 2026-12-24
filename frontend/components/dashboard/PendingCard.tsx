"use client";

import { ClipboardList } from "lucide-react";
import Link from "next/link";
import { Badge, BadgeTone } from "@/components/ui/Badge";
import { Skeleton } from "@/components/ui/Skeleton";
import { useLanguage } from "@/components/LanguageProvider";
import { DashboardSummary } from "@/lib/api";
import { localizeTimes } from "@/lib/alarms";
import { humanizeId } from "@/lib/audit";
import { QuietLine, SectionCard } from "./parts";

const PENDING_KIND_LABELS: Record<string, string> = {
  rule: "rule",
  port_forward: "port_forward",
  one_to_one: "one_to_one",
  npt: "npt",
  outbound_nat: "outbound_nat",
  policy_hierarchy: "policyHierarchy",
  alias: "alias",
  category: "category",
  fw_account: "fwAccount",
  fw_group: "fwGroup",
  ipsec: "ipsec",
  openvpn: "openvpn",
  wireguard: "wireguard",
  host_operation: "hostMaintenance",
  carp_auto_revert: "carpAutoRevert",
  fleet_job: "pluginJob",
};

const PENDING_STATUS_LABELS: Record<string, string> = {
  pending: "pending",
  error: "error",
  revert_failed: "revertFailed",
  starting: "starting",
  submitted: "submitted",
  unknown: "unknown",
  active: "active",
  paused: "paused",
};

const PENDING_STATUS_TONE: Record<string, BadgeTone> = {
  pending: "warning",
  error: "danger",
  revert_failed: "danger",
  starting: "warning",
  submitted: "warning",
  unknown: "danger",
  active: "info",
  paused: "warning",
};

/** The text of a kind or a status of the card; `dashboard.<group>.<key>` (the key is the id itself when the table above has no shorter name), readable words for an id nobody wrote a text for. */
export function pendingText(t: (key: string) => string, group: "kinds" | "statuses", key: string, id: string): string {
  const full = `dashboard.${group}.${key}`;
  const text = t(full);
  return text !== full ? text : humanizeId(id);
}

/** Open actions. The data is the summary the page loads once (the server sends only the kinds the role may read). */
export function PendingCard({ summary }: { summary: DashboardSummary | null }) {
  const { locale, t, ts } = useLanguage();
  return (
    <SectionCard id="pending-actions" title={t("dashboard.pendingActions")} icon={ClipboardList}>
      {summary === null ? (
        <div className="space-y-2">{[0, 1].map((i) => <Skeleton key={i} className="h-10" />)}</div>
      ) : summary.pending_actions.length === 0 ? (
        <QuietLine text={t("dashboard.nothingPending")} info={t("dashboard.nothingPendingDescription")} />
      ) : (
        <ul className="divide-y divide-slate-100">
          {summary.pending_actions.map((item, index) => (
            <li key={index} className="py-2 text-sm">
              <Link href={item.link} className="touch-pad flex items-center justify-between gap-3 hover:underline">
                <span className="min-w-0 truncate">
                  <span className="font-medium text-slate-900">{ts(item.entity_name)}</span>
                  <span className="text-slate-500"> · {pendingText(t, "kinds", PENDING_KIND_LABELS[item.kind] ?? item.kind, item.kind)} · {item.host_name}</span>
                </span>
                <Badge tone={PENDING_STATUS_TONE[item.status] ?? "neutral"} className="shrink-0">
                  {pendingText(t, "statuses", PENDING_STATUS_LABELS[item.status] ?? item.status, item.status)}
                </Badge>
              </Link>
              {item.message && <p className="mt-0.5 truncate text-xs text-slate-400">{localizeTimes(ts(item.message), locale)}</p>}
            </li>
          ))}
        </ul>
      )}
    </SectionCard>
  );
}
