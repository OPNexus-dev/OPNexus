"use client";

// The operations list: filter, search, one row per operation (a rollout's operations - e.g. a CARP pair - as ONE row).
import { useMemo, useState } from "react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Input } from "@/components/ui/Field";
import { SegmentedControl } from "@/components/ui/SegmentedControl";
import { useLanguage } from "@/components/LanguageProvider";
import { GuardedChangeOperation } from "@/lib/api";
import { changeLabel, OutcomeBadges } from "./common";

type Filter = "all" | "running" | "problems";
const PROBLEM = new Set(["conflict", "failed", "inconclusive"]);
const PAGE = 20;

export interface OpGroup { key: string; ops: GuardedChangeOperation[]; first: GuardedChangeOperation }

export function groupOps(ops: GuardedChangeOperation[]): OpGroup[] {
  const map = new Map<string, GuardedChangeOperation[]>();
  for (const o of ops) {
    const k = o.rollout_id ?? o.id;
    map.set(k, [...(map.get(k) ?? []), o]);
  }
  return [...map.entries()].map(([key, list]) => {
    const sorted = [...list].sort((a, b) => (a.rollout_step ?? 0) - (b.rollout_step ?? 0));
    return { key, ops: sorted, first: sorted[0] };
  }).sort((a, b) => b.first.created_at.localeCompare(a.first.created_at));
}

export const needsAttention = (o: GuardedChangeOperation) => o.holds_lock && o.state === "done" || o.state === "overdue" || o.state === "released";

export function OperationsTab({ ops, hostId, onOpen }: { ops: GuardedChangeOperation[]; hostId?: string; onOpen: (g: OpGroup) => void }) {
  const { t, locale } = useLanguage();
  const [filter, setFilter] = useState<Filter>("all");
  const [onlyHost, setOnlyHost] = useState(true);
  const [q, setQ] = useState("");
  const [limit, setLimit] = useState(PAGE);
  const groups = useMemo(() => {
    const s = q.trim().toLowerCase();
    return groupOps(ops).filter(g => {
      if (hostId && onlyHost && !g.ops.some(o => o.host_id === hostId)) return false;
      if (filter === "running" && !g.ops.some(o => o.state !== "done")) return false;
      if (filter === "problems" && !g.ops.some(o => PROBLEM.has(o.outcome ?? "") || needsAttention(o))) return false;
      if (s && !g.ops.some(o => `${o.host_name} ${o.profile.name ?? ""} ${changeLabel(o.change, t)}`.toLowerCase().includes(s))) return false;
      return true;
    });
  }, [ops, filter, onlyHost, hostId, q, t]);
  return <div className="space-y-3">
    <div className="flex flex-wrap items-center gap-3">
      <SegmentedControl label={t("guarded_change.ui.filter")} value={filter} onChange={v => { setFilter(v); setLimit(PAGE); }}
        options={[{ value: "all", label: t("guarded_change.ui.filterAll") }, { value: "running", label: t("guarded_change.ui.filterRunning") }, { value: "problems", label: t("guarded_change.ui.filterProblems") }]} />
      {hostId && <label className="flex items-center gap-2 text-sm text-slate-600"><input type="checkbox" checked={onlyHost} onChange={e => setOnlyHost(e.target.checked)} />{t("guarded_change.ui.onlyThisFirewall")}</label>}
      <Input className="ml-auto max-w-xs" value={q} onChange={e => setQ(e.target.value)} placeholder={t("guarded_change.ui.searchOps")} aria-label={t("guarded_change.ui.searchOps")} />
    </div>
    {groups.length === 0 ? <p className="text-sm text-slate-500">{ops.length ? t("guarded_change.ui.noMatch") : t("guarded_change.noOperations")}</p>
      : <div className="overflow-x-auto"><table className="w-full text-left text-sm [&_th]:pr-3 [&_td]:pr-3 [&_th]:font-medium [&_td]:align-top" data-testid="gc-ops">
        <thead><tr className="border-b border-slate-200 text-xs text-slate-500"><th className="hidden py-2 md:table-cell">{t("guarded_change.ui.when")}</th><th className="hidden sm:table-cell">{t("guarded_change.firewall")}</th><th>{t("guarded_change.changeKind")}</th><th className="hidden md:table-cell">{t("guarded_change.basic.protection")}</th><th>{t("guarded_change.result")}</th></tr></thead>
        <tbody>{groups.slice(0, limit).map(g => <tr key={g.key} className="cursor-pointer border-b border-slate-100 hover:bg-slate-50" onClick={() => onOpen(g)}>
          <td className="hidden whitespace-nowrap py-2 text-xs text-slate-500 md:table-cell">{new Date(g.first.created_at).toLocaleString(locale, { dateStyle: "short", timeStyle: "short" })}</td>
          <td className="hidden whitespace-nowrap sm:table-cell">{g.ops.map(o => o.host_name).join(" + ")}{g.ops.length > 1 && <Badge tone="neutral" className="ml-1">{t("guarded_change.ui.linked")}</Badge>}</td>
          <td><button type="button" className="text-left font-medium text-slate-800 hover:underline" onClick={e => { e.stopPropagation(); onOpen(g); }}>{changeLabel(g.first.change, t)}{"rule" in g.first.change && g.first.change.rule?.description ? ` ${t("guarded_change.quoted", { name: g.first.change.rule.description })}` : ""}</button>
            <span className="block text-xs text-slate-500 sm:hidden">{g.ops.map(o => o.host_name).join(" + ")}</span></td>
          <td className="hidden text-xs text-slate-500 md:table-cell">{g.first.level === "basic" ? t("guarded_change.basic.level") : g.first.profile.name}</td>
          <td><span className="flex flex-wrap gap-1">{g.ops.length === 1 ? <OutcomeBadges op={g.first} />
            : [...new Set(g.ops.map(o => o.state !== "done" ? `s:${o.state}` : `o:${o.outcome}`))].map(k => { const o = g.ops.find(x => (x.state !== "done" ? `s:${x.state}` : `o:${x.outcome}`) === k)!; return <OutcomeBadges key={k} op={o} />; })}</span></td>
        </tr>)}</tbody></table></div>}
    {groups.length > limit && <Button variant="outline" onClick={() => setLimit(limit + PAGE)}>{t("guarded_change.ui.showMore", { n: String(groups.length - limit) })}</Button>}
  </div>;
}
