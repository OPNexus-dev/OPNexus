"use client";
import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { Download, Printer, ScrollText } from "lucide-react";
import { api, AuditChangeReport, AuditOperation, Host } from "@/lib/api";
import { AUDIT_KINDS, auditEntityLabel, auditLabel, auditTone, dateInputValue, dayBoundary } from "@/lib/audit";
import { APP_VERSION } from "@/lib/version";
import { AuditOperationDetail } from "@/components/AuditOperationDetail";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Column, DataTable } from "@/components/ui/DataTable";
import { EmptyState } from "@/components/ui/EmptyState";
import { Input, Label, Select } from "@/components/ui/Field";
import { PageHeader } from "@/components/ui/PageHeader";
import { useLanguage } from "@/components/LanguageProvider";
import { PrintLogo, usePrintLight } from "@/components/PrintSheet";

const DEFAULT_DAYS = 30;

/** Change report (R13): every change since a date, one row per operation, with CSV download and a print view. Read only. */
export default function ChangeReportPage() {
  const { t, tn, ts, locale, errorMessage } = useLanguage();
  const lbl = (ns: "kind" | "action" | "status", key: string, kind?: string) => auditLabel(t, ns, key, kind);
  const [from, setFrom] = useState(() => dateInputValue(new Date(Date.now() - DEFAULT_DAYS * 86_400_000)));
  const [until, setUntil] = useState("");
  const [hostId, setHostId] = useState("");
  const [actor, setActor] = useState("");
  const [kind, setKind] = useState("");
  const [refused, setRefused] = useState(false);
  const [hosts, setHosts] = useState<Host[]>([]);
  const [report, setReport] = useState<AuditChangeReport | null>(null);
  const [error, setError] = useState("");
  const [csvBusy, setCsvBusy] = useState(false);
  // The report is "as of" the moment it was asked for; it does not move while the page stays open.
  const [asked, setAsked] = useState(() => new Date());

  const filters = useMemo(() => ({
    since: dayBoundary(from, "start"), until: dayBoundary(until, "end"), host_id: hostId, actor: actor.trim(), kind, include_refused: refused,
  }), [from, until, hostId, actor, kind, refused]);

  usePrintLight();   // a report is printed on white paper whatever theme the screen uses

  useEffect(() => { api.listHosts().then(setHosts).catch(() => setHosts([])); }, []);

  useEffect(() => {
    if (!filters.since) { setReport(null); return; }
    let active = true; setError("");
    const timer = setTimeout(() => {
      api.auditChanges(filters)
        .then((r) => { if (active) { setReport(r); setAsked(new Date()); } })
        .catch((e) => { if (active) { setReport(null); setError(errorMessage(e)); } });
    }, 250);
    return () => { active = false; clearTimeout(timer); };
  }, [filters, errorMessage]);

  async function download() {
    setCsvBusy(true); setError("");
    try {
      const { blob, filename } = await api.auditChangesCsv(filters);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a"); a.href = url; a.download = filename; a.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) { setError(errorMessage(e, "audit.report.csvFailed")); } finally { setCsvBusy(false); }
  }

  const day = (value: string) => new Date(`${value}T12:00:00`).toLocaleDateString(locale);
  const hostName = hosts.find((h) => h.id === hostId)?.name;
  const activeFilters = [hostName && `${t("audit.report.firewall")}: ${hostName}`, actor.trim() && `${t("audit.report.user")}: ${actor.trim()}`, kind && `${t("audit.typeLabel")}: ${lbl("kind", kind)}`, refused && t("audit.report.includeRefused")].filter(Boolean) as string[];
  // A firewall name (test-fw-3) stays on one line, also on paper; only the "+2 more" behind it may wrap.
  const hostsText = (op: AuditOperation) => {
    const names = op.hosts.map((h) => h.name).filter(Boolean) as string[];
    if (names.length === 0) return "—";
    return names.length === 1 ? <span className="whitespace-nowrap">{names[0]}</span> : <><span className="whitespace-nowrap">{names[0]}</span> {t("audit.moreHosts", { count: names.length - 1 })}</>;
  };

  // The time is a "high" column, not a primary one: on a phone the first primary column is the title of the card, and the operation (it carries names a person typed,
  // which can be one long unbroken word) belongs there, not among the badges at the side.
  const columns: Column<AuditOperation>[] = [
    { key: "time", header: t("audit.col.time"), priority: "high", tabular: true, className: "whitespace-nowrap", cell: (op) => new Date(op.started_at).toLocaleString(locale) },
    {
      key: "operation", header: t("audit.col.operation"), priority: "primary", isTitle: true,
      cell: (op) => (
        <div className="min-w-0">
          <span className="font-medium text-slate-900 [overflow-wrap:anywhere]">{lbl("action", op.action)} · {auditEntityLabel(t, op.entity_name) || lbl("kind", op.kind)}{op.batch_rows != null ? <span className="font-normal text-slate-500"> ({tn("audit.batchRows", op.batch_rows)})</span> : op.entities > 1 && <span className="font-normal text-slate-500"> {t("audit.moreEntities", { count: op.entities - 1 })}</span>}</span>
          {(op.comment || op.message) && <span className="block min-w-0 [overflow-wrap:anywhere] text-xs font-normal text-slate-500">{op.comment ? `“${op.comment}”` : ts(op.message!)}</span>}
        </div>
      ),
    },
    { key: "actor", header: t("audit.col.user"), priority: "high", cell: (op) => op.actor },
    { key: "host", header: t("audit.col.host"), priority: "high", cell: (op) => hostsText(op) },
    { key: "result", header: t("audit.col.result"), priority: "primary", cell: (op) => <Badge tone={auditTone(op.result)}>{lbl("status", op.result, op.kind)}</Badge> },
  ];

  return (
    <div className="print-sheet">
      <div className="print:hidden">
        <PageHeader
          title={t("audit.report.title")}
          info={t("audit.report.intro")}
          actions={<>
            <Link href="/audit" className="inline-flex min-h-[2.5rem] items-center rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-700 hover:bg-slate-50 [@media(pointer:coarse)]:min-h-11">{t("audit.report.back")}</Link>
            <Button variant="outline" disabled={!report || csvBusy} loading={csvBusy} onClick={download}><Download size={14} />{csvBusy ? t("audit.report.csvBusy") : t("audit.report.csv")}</Button>
            <Button disabled={!report} onClick={() => window.print()}><Printer size={14} />{t("audit.report.print")}</Button>
          </>}
        />
        <div className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div><Label htmlFor="report-from">{t("audit.report.from")}</Label><Input id="report-from" type="date" value={from} max={until || undefined} onChange={(e) => setFrom(e.target.value)} /></div>
          <div><Label htmlFor="report-until">{t("audit.report.until")}</Label><Input id="report-until" type="date" value={until} min={from || undefined} onChange={(e) => setUntil(e.target.value)} /></div>
          <div>
            <Label htmlFor="report-host">{t("audit.report.firewall")}</Label>
            <Select id="report-host" value={hostId} onChange={(e) => setHostId(e.target.value)}>
              <option value="">{t("audit.report.allFirewalls")}</option>
              {hosts.map((h) => <option key={h.id} value={h.id}>{h.name}</option>)}
            </Select>
          </div>
          <div>
            <Label htmlFor="report-kind">{t("audit.typeLabel")}</Label>
            <Select id="report-kind" value={kind} onChange={(e) => setKind(e.target.value)}>
              <option value="">{t("audit.allTypes")}</option>
              {AUDIT_KINDS.map((k) => <option key={k} value={k}>{lbl("kind", k)}</option>)}
            </Select>
          </div>
          <div><Label htmlFor="report-actor">{t("audit.report.user")}</Label><Input id="report-actor" value={actor} maxLength={150} placeholder={t("audit.report.userPlaceholder")} onChange={(e) => setActor(e.target.value)} /></div>
          <label className="flex items-center gap-2 text-sm text-slate-700 sm:col-span-2 lg:pt-7">
            <input type="checkbox" checked={refused} onChange={(e) => setRefused(e.target.checked)} />{t("audit.report.includeRefused")}
          </label>
        </div>
      </div>

      {/* What a printed page shows above the table: the title, the period and the filters, so the paper stands on its own. */}
      <div className="mb-4 hidden print:block">
        <PrintLogo />
        <h1 className="text-2xl font-semibold text-slate-900">{t("audit.report.title")}</h1>
        <p className="text-sm text-slate-600">{t("audit.report.generated", { when: asked.toLocaleString(locale), version: APP_VERSION })}</p>
      </div>
      {from && (
        <p className="mb-1 text-sm text-slate-600 print:text-slate-900">
          {until ? t("audit.report.period", { from: day(from), until: day(until) }) : t("audit.report.periodOpen", { from: day(from) })}
          {activeFilters.length > 0 && <> · {t("audit.report.filters", { filters: activeFilters.join(", ") })}</>}
        </p>
      )}

      {!from && <p className="text-slate-500">{t("audit.report.needDate")}</p>}
      {error && <p role="alert" className="mb-3 text-red-600">{error}</p>}
      {from && !report && !error && <p className="text-slate-500">{t("common.loading")}</p>}
      {report && (
        <>
          <p className="mb-2 text-sm font-medium text-slate-900">{t("audit.report.count", { total: report.total })}</p>
          {report.truncated && <p role="status" className="mb-2 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-sm text-amber-900">{t("audit.report.truncated", { max: report.max_operations })}</p>}
          {report.skipped.refused > 0 && <p className="mb-2 text-xs text-slate-500">{t("audit.report.refusedHidden", { count: report.skipped.refused })}</p>}
          <DataTable
            label={t("audit.report.title")}
            rows={report.items}
            rowKey={(op) => op.correlation_id}
            columns={columns}
            mobile="list"
            detail={{ render: (op) => <AuditOperationDetail operation={op} /> }}
            empty={<EmptyState icon={ScrollText} title={t("audit.report.empty")} />}
          />
        </>
      )}
    </div>
  );
}
