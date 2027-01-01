"use client";

import { FirewallCategory, Host, Rule, RuleUsage } from "@/lib/api";
import { CategoryTags } from "@/components/CategoryTags";
import { ActionBadge, DeploymentIcon } from "@/components/RuleBits";
import { LifecycleBadges } from "@/components/RuleLifecycleBits";
import { WorkflowBadge } from "@/components/WorkflowBadge";
import { ApprovalBadge } from "@/components/ApprovalRequestDialog";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Column, DataTable, Sort } from "@/components/ui/DataTable";
import { Tooltip } from "@/components/ui/Tooltip";
import { useLanguage } from "@/components/LanguageProvider";
import { wordText } from "@/lib/reviewValue";
import clsx from "clsx";
import { CURSOR_CLASS } from "@/lib/ruleShortcuts";
import type { LifecycleConfig } from "@/lib/ruleLifecycle";
import { CalendarCheck, CalendarClock, Copy, History, Pencil, Rocket, ShieldCheck, Trash2 } from "lucide-react";

export type SortKey = "description" | "action" | "source" | "destination" | "state" | "lastHit";
export interface SortState { key: SortKey; dir: "asc" | "desc" }

/** The rule lifecycle (R22) in the list: given only while the feature is on, so without it the list is exactly the old one. */
export interface LifecycleListProps {
  config: LifecycleConfig;
  canRecertify: boolean;
  onOpen: (rule: Rule) => void;
  onRecertify: (rule: Rule) => void;
}

const endpoint = (net: string, port: string | null) => (port ? `${net}:${port}` : net);

/**
 * The compact list of the rules page: one row per rule on a desktop and tablet, one card per rule on a phone (DataTable), with when it last matched
 * something. Sorting is done by the page (`sort` is controlled), so the order also applies to the cards view and the bulk selection.
 */
export function RulesTable({ rules, hostsById, usage, selected, onSelectionChange, sort, onSortChange, secondsLeft, confirmingId, readOnly, removing = [], canDeploy = true, cursorId, lifecycle, categories,
  onEdit, onPreview, onHistory, onDuplicate, onDelete, onConfirm, guardedDelete }: {
  rules: Rule[]; hostsById: Map<string, Host>; usage: Map<string, RuleUsage>; selected: Set<string>;
  onSelectionChange: (next: Set<string>) => void; sort: SortState; onSortChange: (sort: SortState | null) => void;
  secondsLeft: (deadline: string) => number; confirmingId: string | null; readOnly: boolean; /** Rules whose delete is running: their delete action is off (RV15a N5). */ removing?: string[];
  /** The account may roll changes out (policy.deploy): without it the row action "Review & roll out" is greyed out (the page says why). */
  canDeploy?: boolean;
  /** The row the keyboard cursor stands on (j/k), if any. */
  cursorId?: string | null;
  lifecycle?: LifecycleListProps | null;
  /** B-1b: the central categories by id, to show the small coloured tags of a rule; without them the list is as it was. */
  categories?: Map<string, FirewallCategory>;
  onEdit: (rule: Rule) => void; onPreview: (rule: Rule) => void; onHistory: (rule: Rule) => void; onDuplicate: (rule: Rule) => void;
  onDelete: (id: string) => void; onConfirm: (id: string) => void;
  /** "Delete guarded" (Guarded Change): given only while Guarded Change is on and the person may start it, so without it the list is exactly the old one. */
  guardedDelete?: ((rule: Rule) => void) | null;
}) {
  const { t, locale } = useLanguage();

  function ago(iso: string): string {
    const minutes = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 60000));
    if (minutes < 1) return t("rules.usage.justNow");
    if (minutes < 60) return t("rules.usage.minutesAgo", { n: minutes });
    if (minutes < 60 * 48) return t("rules.usage.hoursAgo", { n: Math.round(minutes / 60) });
    return t("rules.usage.daysAgo", { n: Math.round(minutes / 1440) });
  }
  const date = (iso: string) => new Date(iso).toLocaleString(locale);

  function lastHit(rule: Rule) {
    const u = usage.get(rule.id);
    if (!u) return <span className="text-slate-400">—</span>;
    const partial = u.hosts_total > 1 && u.hosts_tracked < u.hosts_total ? ` ${t("rules.usage.partialTip", { tracked: u.hosts_tracked, total: u.hosts_total })}` : "";
    switch (u.state) {
      case "used":
        return <Tooltip content={t("rules.usage.usedTip", { date: date(u.last_hit_at!) }) + partial}><span>{ago(u.last_hit_at!)}</span></Tooltip>;
      case "unused":
        return <Tooltip content={t("rules.usage.unusedTip", { date: date(u.watching_since!), days: u.days }) + partial}><span><Badge tone="warning">{t("rules.usage.unusedBadge", { days: u.days })}</Badge></span></Tooltip>;
      case "collecting":
        return <Tooltip content={t("rules.usage.collectingTip", { date: date(u.watching_since!), days: u.days }) + partial}><span><Badge tone="neutral">{t("rules.usage.collectingBadge")}</Badge></span></Tooltip>;
      case "disabled":
        return <Tooltip content={t("rules.usage.disabledTip")}><span className="text-slate-400">—</span></Tooltip>;
      default:
        return <Tooltip content={t("rules.usage.unknownTip")}><span className="text-slate-400">—</span></Tooltip>;
    }
  }


  const columns: Column<Rule>[] = [
    { key: "action", header: t("rules.table.col.action"), priority: "primary", cell: (rule) => <ActionBadge action={rule.action} /> },
    {
      key: "description", header: t("rules.table.col.name"), priority: "primary", isTitle: true, className: "max-w-[16rem]",
      cell: (rule) => {
        const hostNames = rule.effective_host_ids.map((id) => hostsById.get(id)?.name ?? id.slice(0, 8)).join(", ");
        return (
          <>
            <span className="block break-words font-medium text-slate-900 sm:truncate" title={rule.description}>{rule.description}</span>
            <span className="block break-words text-xs font-normal text-slate-500 sm:truncate" title={hostNames}>
              {rule.interface} · {rule.direction === "in" ? t("rules.dirIn") : t("rules.dirOut")} · {wordText(t, "ipprotocol", rule.ipprotocol) ?? rule.ipprotocol} · {rule.protocol} · {t("rules.table.col.targets")} {rule.workflow_counts.active_targets}/{rule.workflow_counts.targets}
              {!rule.enabled ? t("rules.disabledSuffix") : ""}
            </span>
            {categories && <CategoryTags ids={rule.category_ids} categories={categories} className="mt-1" />}
            {lifecycle && <LifecycleBadges lifecycle={rule.lifecycle} config={lifecycle.config} />}
          </>
        );
      },
    },
    { key: "source", header: t("rules.table.col.source"), priority: "high", mono: true, className: "max-w-[9rem]", cell: (rule) => <span className="block break-all sm:truncate" title={endpoint(rule.source_net, rule.source_port)}>{endpoint(rule.source_net, rule.source_port)}</span> },
    { key: "destination", header: t("rules.table.col.destination"), priority: "high", mono: true, className: "max-w-[10rem]", cell: (rule) => <span className="block break-all sm:truncate" title={endpoint(rule.destination_net, rule.destination_port)}>{endpoint(rule.destination_net, rule.destination_port)}</span> },
    {
      key: "state", header: t("rules.table.col.state"), priority: "high",
      cell: (rule) => {
        const waiting = rule.deployments.filter((d) => d.status === "pending");
        const pending = waiting.some((d) => !d.revert_deadline || secondsLeft(d.revert_deadline) > 0);   // a window that ran out is not confirmable: the server takes the change back
        const ranOut = waiting.length > 0 && !pending;
        return (
          <div className="flex flex-wrap items-center gap-1.5 [&_span]:whitespace-nowrap">
            <WorkflowBadge state={rule.workflow_state} />
            <ApprovalBadge kind="rule" id={rule.id} />
            {rule.deployments.map((d) => (
              <Tooltip key={d.host_id} content={`${d.host_name}${d.status === "pending" && d.revert_deadline ? ` ${t("rules.expiresIn", { seconds: secondsLeft(d.revert_deadline) })}` : ""}`}>
                <span><DeploymentIcon status={d.status} /></span>
              </Tooltip>
            ))}
            {pending && !readOnly && (
              <Button variant="secondary" disabled={confirmingId === rule.id} onClick={() => onConfirm(rule.id)}>
                <ShieldCheck size={13} />{t("rules.table.confirmShort")}
              </Button>
            )}
            {ranOut && <span className="text-xs font-medium text-amber-800">{t("rules.windowRanOut")}</span>}
          </div>
        );
      },
    },
    { key: "lastHit", header: t("rules.table.col.lastHit"), priority: "medium", className: "whitespace-nowrap text-slate-600", cell: lastHit },
  ];
  // Every column is sortable through the page (the page sorts, the table shows the state).
  const sortable = columns.map((c) => ({ ...c, sortable: true }));

  return (
    <DataTable
      label={t("rules.title")}
      rows={rules}
      rowKey={(rule) => rule.id}
      columns={sortable}
      sortMode="server"
      sort={sort as Sort}
      onSortChange={(next) => onSortChange(next as SortState | null)}
      selection={readOnly ? undefined : {
        selected,
        onChange: onSelectionChange,
        rowLabel: (rule) => t("rules.bulk.selectRule", { name: rule.description }),
        selectAllLabel: t("rules.bulk.selectAll"),
      }}
      currentKey={cursorId}
      rowClassName={(rule) => clsx(selected.has(rule.id) && "bg-brand-50/40", cursorId === rule.id && CURSOR_CLASS)}
      actions={(rule) => {
        const locked = rule.deployments.some((d) => ["pending", "revert_failed"].includes(d.status));
        return [
          { key: "edit", label: t("rules.edit"), icon: Pencil, onSelect: () => onEdit(rule), disabled: readOnly || locked },
          { key: "deploy", label: t("rules.reviewPush"), icon: Rocket, onSelect: () => onPreview(rule), disabled: readOnly || !canDeploy },
          { key: "history", label: t("rules.historyTitle"), icon: History, onSelect: () => onHistory(rule) },
          { key: "duplicate", label: t("rules.duplicateTitle"), icon: Copy, onSelect: () => onDuplicate(rule), disabled: readOnly },
          ...(lifecycle ? [
            // Also while a change waits for confirmation: the lifecycle has its own version mark and does not touch the draft.
            { key: "lifecycle", label: t("ruleLifecycle.rowAction.open"), icon: CalendarClock, onSelect: () => lifecycle.onOpen(rule) },
            { key: "recertify", label: t("ruleLifecycle.rowAction.recertify"), icon: CalendarCheck, onSelect: () => lifecycle.onRecertify(rule), disabled: !lifecycle.canRecertify },
          ] : []),
          ...(guardedDelete && rule.deployments.some(d => d.status === "success")
            ? [{ key: "guardedDelete", label: t("guarded_change.guardedRemove.button"), icon: ShieldCheck, onSelect: () => guardedDelete(rule), disabled: readOnly || locked }] : []),
          { key: "delete", label: t("rules.delete"), icon: Trash2, tone: "danger", onSelect: () => onDelete(rule.id), disabled: readOnly || removing.includes(rule.id) },
        ];
      }}
    />
  );
}
