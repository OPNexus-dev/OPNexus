"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { CalendarCheck, ClipboardCheck, Download, Pencil, RotateCcw } from "lucide-react";
import { useLanguage } from "@/components/LanguageProvider";
import { ExpiryStateBadge, reasonText, useLifecycleFormat } from "@/components/RuleLifecycleBits";
import { RuleLifecycleDialog } from "@/components/RuleLifecyclePanel";
import { ActionBadge } from "@/components/RuleBits";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { useConfirm } from "@/components/ui/Confirm";
import { Column, DataTable } from "@/components/ui/DataTable";
import { EmptyState } from "@/components/ui/EmptyState";
import { FilterBar } from "@/components/ui/FilterBar";
import { Loading } from "@/components/ui/Loading";
import { StatChip } from "@/components/ui/StatChip";
import { useToast } from "@/components/ui/Toast";
import { api, LifecycleFilter, LifecycleReport, LifecycleReportItem } from "@/lib/api";
import { LifecycleConfig, runRecertify } from "@/lib/ruleLifecycle";
import { useCan } from "@/lib/usePermissions";

const FILTERS: LifecycleFilter[] = ["review_due", "review_overdue", "expiring", "expired", "problem", "no_owner"];
/** The chips: what an administrator wants to see first. The select has the rest. */
const CHIPS: { filter: LifecycleFilter; tone: "warning" | "info" | "danger" }[] = [
  { filter: "review_due", tone: "warning" }, { filter: "expiring", tone: "info" }, { filter: "problem", tone: "danger" },
];

/**
 * The tab "Lifecycle" of the rules page (R22 B7, B9): the report "recertification due". One line per central rule with owner, ticket, review date, last review
 * and the state of its expiry; a counter per filter, "CSV" for an auditor, "mark as reviewed" per rule and for a selection (`policy.recertify`).
 * Only mounted while the feature is on.
 */
export function RuleLifecycleReport({ config, onChanged }: { config: LifecycleConfig; onChanged?: () => void }) {
  const { t, errorMessage } = useLanguage();
  const toast = useToast();
  const confirmAction = useConfirm();
  const fmt = useLifecycleFormat();
  const mayRecertify = useCan("policy.recertify");
  const mayDeploy = useCan("policy.deploy");
  const [filter, setFilter] = useState<LifecycleFilter>("all");
  const [search, setSearch] = useState("");
  const [report, setReport] = useState<LifecycleReport | null>(null);
  const [counts, setCounts] = useState<Record<string, number> | null>(null);
  const [error, setError] = useState("");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [working, setWorking] = useState(false);
  const [csvBusy, setCsvBusy] = useState(false);
  const [open, setOpen] = useState<LifecycleReportItem | null>(null);
  const seq = useRef(0);

  const load = useCallback(async (which: LifecycleFilter) => {
    const mine = ++seq.current;
    try {
      const data = await api.ruleLifecycleReport(which);
      if (mine !== seq.current) return;
      setReport(data);
      setCounts(data.counts);
      setError("");
    } catch (e) {
      if (mine === seq.current) setError(errorMessage(e, "ruleLifecycle.report.loadFailed"));
    }
  }, [errorMessage]);

  useEffect(() => { void load(filter); }, [filter, load]);

  const refresh = () => { void load(filter); onChanged?.(); };
  const items = (report?.items ?? []).filter((i) => !search.trim() || [i.description, i.owner, i.ticket, i.interface].join(" ").toLowerCase().includes(search.trim().toLowerCase()));
  const count = (f: LifecycleFilter) => counts?.[f] ?? 0;
  const pick = (value: LifecycleFilter) => { setFilter((current) => (current === value ? "all" : value)); setSelected(new Set()); };

  async function recertifyIds(ids: string[], names: string[]) {
    if (!(await confirmAction(ids.length === 1 ? t("ruleLifecycle.recertifyConfirm", { name: names[0], days: config.reviewIntervalDays }) : t("ruleLifecycle.bulk.confirm", { count: ids.length, days: config.reviewIntervalDays }),
      { confirmLabel: t("ruleLifecycle.recertify") }))) return;
    setWorking(true);
    setError("");
    try {
      const outcome = await runRecertify(ids.map((id, n) => ({ id, name: names[n] })), (item) => api.recertifyRule(item.id));
      setSelected(new Set());
      await load(filter);      // first: a successful load clears the message below
      onChanged?.();
      if (outcome.done.length > 0) toast.show(t("ruleLifecycle.bulk.done", { count: outcome.done.length }), "success");
      if (outcome.failed.length > 0) {
        setError(t("ruleLifecycle.bulk.failedSome", { count: outcome.failed.length, names: outcome.failed.slice(0, 5).map((f) => f.item.name).join(", "), reason: errorMessage(outcome.failed[0].error, "ruleLifecycle.recertifyFailed") }));
      }
    } finally {
      setWorking(false);
    }
  }

  async function retry(item: LifecycleReportItem) {
    try {
      await api.retryRuleExpiry(item.rule_id);
      toast.show(t("ruleLifecycle.retried"), "success");
      refresh();
    } catch (e) {
      setError(errorMessage(e, "ruleLifecycle.retryFailed"));
    }
  }

  async function downloadCsv() {
    setCsvBusy(true);
    setError("");
    try {
      const { blob, filename } = await api.ruleLifecycleCsv(filter);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url; a.download = filename; a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) {
      setError(errorMessage(e, "ruleLifecycle.report.csvFailed"));
    } finally {
      setCsvBusy(false);
    }
  }

  const reviewBadge = (i: LifecycleReportItem) => {
    if (!i.review_on) return <span className="text-slate-400">—</span>;
    const tone = i.review_state === "overdue" ? "danger" : i.review_state === "due" ? "warning" : null;
    return (
      <span className="flex flex-wrap items-center gap-1">
        <span className="whitespace-nowrap">{fmt.day(i.review_on)}</span>
        {tone && <Badge tone={tone}>{t(`ruleLifecycle.report.review.${i.review_state}`)}</Badge>}
      </span>
    );
  };

  const columns: Column<LifecycleReportItem>[] = [
    {
      key: "description", header: t("ruleLifecycle.report.col.rule"), priority: "primary", isTitle: true, className: "max-w-[16rem]", sortable: true, sortValue: (i) => i.description.toLowerCase(),
      cell: (i) => (
        <>
          <span className="flex flex-wrap items-center gap-1.5"><span className="break-words font-medium text-slate-900">{i.description}</span><ActionBadge action={i.action} /></span>
          <span className="block break-words text-xs font-normal text-slate-500">{i.interface}{i.targets.length > 0 ? ` · ${i.targets.join(", ")}` : ""}{!i.enabled ? t("rules.disabledSuffix") : ""}</span>
        </>
      ),
    },
    { key: "owner", header: t("ruleLifecycle.report.col.owner"), priority: "high", sortable: true, sortValue: (i) => (i.owner ?? "").toLowerCase() || null, cell: (i) => i.owner || <span className="text-slate-400">—</span> },
    { key: "ticket", header: t("ruleLifecycle.report.col.ticket"), priority: "medium", sortable: true, sortValue: (i) => i.ticket || null, cell: (i) => i.ticket || <span className="text-slate-400">—</span> },
    { key: "review", header: t("ruleLifecycle.report.col.reviewOn"), priority: "high", sortable: true, sortValue: (i) => i.review_on, cell: reviewBadge },
    {
      key: "reviewed", header: t("ruleLifecycle.report.col.reviewed"), priority: "medium", sortable: true, sortValue: (i) => (i.reviewed_at ? Date.parse(i.reviewed_at) : null),
      cell: (i) => (i.reviewed_at ? <span>{fmt.instant(i.reviewed_at)}{i.reviewed_by ? <span className="block text-xs text-slate-500">{i.reviewed_by}</span> : null}</span> : <span className="text-slate-400">—</span>),
    },
    {
      key: "expires", header: t("ruleLifecycle.report.col.expires"), priority: "high", sortable: true, sortValue: (i) => (i.expires_at ? Date.parse(i.expires_at) : null),
      cell: (i) => (i.expires_at ? (
        <span>{fmt.instant(i.expires_at)}<span className="block text-xs text-slate-500">{i.auto_disable ? t("ruleLifecycle.report.automatic") : t("ruleLifecycle.report.reminder")}</span></span>
      ) : <span className="text-slate-400">—</span>),
    },
    {
      key: "state", header: t("ruleLifecycle.report.col.state"), priority: "high", sortable: true, sortValue: (i) => i.expiry_state,
      cell: (i) => (i.expiry_state === "none" ? <span className="text-slate-400">—</span> : (
        <span className="flex flex-col items-start gap-0.5">
          <ExpiryStateBadge state={i.expiry_state} />
          {i.reason && <span className="text-xs text-slate-600">{reasonText(t, null, i.reason)}</span>}
        </span>
      )),
    },
  ];

  const nothing = report && report.items.length === 0;
  return (
    <div className="space-y-4" data-testid="lifecycle-report">
      <p className="text-sm text-slate-600">{t("ruleLifecycle.report.intro")}</p>
      <FilterBar
        search={{ value: search, onChange: setSearch, placeholder: t("ruleLifecycle.report.searchPlaceholder"), label: t("ruleLifecycle.report.searchLabel") }}
        filters={[{
          key: "state", label: t("ruleLifecycle.report.filterLabel"), value: filter === "all" ? "" : filter, onChange: (v) => { setFilter((v || "all") as LifecycleFilter); setSelected(new Set()); },
          allLabel: `${t("ruleLifecycle.report.filter.all")} (${count("all")})`,
          options: FILTERS.map((f) => ({ value: f, label: `${t(`ruleLifecycle.report.filter.${f}`)} (${count(f)})` })),
        }]}
        onReset={() => { setFilter("all"); setSearch(""); }}
        trailing={(
          <>
            {counts && CHIPS.map(({ filter: f, tone }) => <StatChip key={f} tone={tone} count={count(f)} label={t(`ruleLifecycle.chip.${f}`)} onClick={() => pick(f)} active={filter === f} />)}
            <Button variant="outline" onClick={downloadCsv} loading={csvBusy}><Download size={14} />{t("ruleLifecycle.report.csv")}</Button>
          </>
        )}
      />
      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
      {mayRecertify && selected.size > 0 && (
        <div className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-200 bg-white px-4 py-2.5 text-sm">
          <span className="text-slate-600">{t("rules.bulk.selected", { count: selected.size })}</span>
          <Button disabled={working} loading={working} onClick={() => { const rows = items.filter((i) => selected.has(i.rule_id)); void recertifyIds(rows.map((r) => r.rule_id), rows.map((r) => r.description)); }}>
            <CalendarCheck size={14} />{t("ruleLifecycle.bulk.recertify", { count: selected.size })}
          </Button>
          <Button variant="ghost" onClick={() => setSelected(new Set())}>{t("rules.bulk.clear")}</Button>
        </div>
      )}
      {report === null && !error && <Loading>{t("common.loading")}</Loading>}
      {report !== null && (nothing || items.length === 0) ? (
        <EmptyState icon={ClipboardCheck} title={filter === "all" && !search ? t("ruleLifecycle.report.none") : t("ruleLifecycle.report.noMatch")}
          action={filter !== "all" || search ? <Button variant="ghost" onClick={() => { setFilter("all"); setSearch(""); }}>{t("rules.resetSelection")}</Button> : undefined} />
      ) : report !== null && (
        <DataTable
          label={t("ruleLifecycle.report.title")}
          rows={items}
          rowKey={(i) => i.rule_id}
          columns={columns}
          selection={mayRecertify ? { selected, onChange: setSelected, rowLabel: (i) => t("rules.bulk.selectRule", { name: i.description }), selectAllLabel: t("rules.bulk.selectAll") } : undefined}
          actions={(i) => [
            { key: "open", label: t("ruleLifecycle.rowAction.open"), icon: Pencil, onSelect: () => setOpen(i) },
            ...(mayRecertify ? [{ key: "recertify", label: t("ruleLifecycle.rowAction.recertify"), icon: CalendarCheck, onSelect: () => void recertifyIds([i.rule_id], [i.description]) }] : []),
            ...((i.expiry_state === "failed" || i.expiry_state === "skipped") && i.auto_disable && i.expires_at ? [{ key: "retry", label: t("ruleLifecycle.retry"), icon: RotateCcw, onSelect: () => void retry(i), disabled: !mayDeploy }] : []),
          ]}
        />
      )}
      {open && <RuleLifecycleDialog rule={{ id: open.rule_id, description: open.description, action: open.action }} config={config} onClose={() => setOpen(null)} onChanged={refresh} />}
    </div>
  );
}
