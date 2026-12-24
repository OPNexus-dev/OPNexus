"use client";

// Move from ISC to Kea or dnsmasq: the report of stage 1 for one firewall (1.44 Phase 2, P2-13). Read only: the page asks the server for a report
// and shows it; it writes nothing, anywhere. The static assignments (MAC addresses, names) are in the answer only for a caller with `hosts.leases`;
// they live in component state while the page is open and nowhere else (no storage, no URL). Stage 2 (P2-20) adds the plan on this page.
// The static path wins over `app/network/[tab]` for /network/dhcp/migration; /network/dhcp stays the DHCP tab.
import { useLanguage } from "@/components/LanguageProvider";
import { NoDhcpCard, TodoCard } from "@/components/network/MigrationAttentionCards";
import { MigrationBatchCard } from "@/components/network/MigrationBatchCard";
import { MigrationIscStep } from "@/components/network/MigrationIscStep";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Column, DataTable } from "@/components/ui/DataTable";
import { Select } from "@/components/ui/Field";
import { PageHeader } from "@/components/ui/PageHeader";
import { SegmentedControl } from "@/components/ui/SegmentedControl";
import { Skeleton } from "@/components/ui/Skeleton";
import { api, Host } from "@/lib/api";
import {
  MIGRATION_VERDICTS, MigrationAnswer, MigrationInterface, MigrationItem, MigrationReport, MigrationTargetService, VERDICT_TONE, checklistKeys, isWarningNote, percentSettled,
  sortedReasons, subjectText, visibleItems,
} from "@/lib/dhcpMigration";
import { Printer, RefreshCw } from "lucide-react";
import { useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useRef, useState } from "react";
import { useRequestSeq } from "@/lib/useRequestSeq";
import { PrintLogo } from "@/components/PrintSheet";

// useSearchParams needs a Suspense boundary: the DHCP page links here with ?host=<firewall id>.
export default function DhcpMigrationPage() {
  return (
    <Suspense fallback={<Skeleton className="h-64 w-full" />}>
      <MigrationContent />
    </Suspense>
  );
}

function ItemName({ item }: { item: MigrationItem }) {
  const { t } = useLanguage();
  const n = typeof item.params.n === "number" ? ` #${item.params.n}` : "";
  const who = subjectText(item);
  return (
    <span>
      <span className="text-slate-500">{t(`dhcp.migration.category.${item.category}`)}</span>{" "}
      <span className="font-mono text-xs">{item.source}{n}</span>
      {who && <span className="mt-0.5 block font-mono text-xs text-slate-700" data-testid="migration-subject">{who}</span>}
    </span>
  );
}

function InterfaceCard({ iface, report, onlyAttention }: { iface: MigrationInterface; report: MigrationReport; onlyAttention: boolean }) {
  const { t } = useLanguage();
  const rows = visibleItems(iface, onlyAttention);
  const columns: Column<MigrationItem>[] = [
    { key: "item", header: t("dhcp.migration.col.item"), priority: "primary", isTitle: true, cell: (i) => <ItemName item={i} /> },
    { key: "verdict", header: t("dhcp.migration.col.verdict"), priority: "primary", cell: (i) => <Badge tone={VERDICT_TONE[i.verdict]}>{t(`dhcp.migration.verdict.${i.verdict}`)}</Badge> },
    {
      key: "note", header: t("dhcp.migration.col.note"), priority: "high",
      cell: (i) => {
        const texts = [i.reason, ...i.hints].filter(Boolean).map((code) => t(`dhcp.migration.reason.${code}`));
        return texts.length ? texts.join(" · ") : "–";
      },
    },
  ];
  const s = iface.staticmaps;
  return (
    <Card className="mb-4 print:break-inside-avoid print:border-slate-400 print:shadow-none" data-testid={`migration-if-${iface.key}`}>
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3">
        <h2 className="text-sm font-semibold text-slate-700">
          {iface.label || iface.key} <span className="font-mono text-xs font-normal text-slate-500">{iface.key}{iface.network ? ` · ${iface.network}` : ""}</span>
        </h2>
        <div className="flex flex-wrap gap-1">
          {iface.no_dhcp !== "" && <Badge tone="warning" data-testid={`migration-no-dhcp-badge-${iface.key}`}>{t("dhcp.migration.noDhcp.badge")}</Badge>}
          {!iface.enabled && iface.no_dhcp === "" && <Badge tone="neutral">{t("dhcp.migration.interfaceOff")}</Badge>}
          {iface.enabled && !iface.network && <Badge tone="warning">{t("dhcp.migration.noNetwork")}</Badge>}
          {MIGRATION_VERDICTS.filter((v) => (iface.counts[v] ?? 0) > 0).map((v) => (
            <Badge key={v} tone={VERDICT_TONE[v]}>{iface.counts[v]} {t(`dhcp.migration.verdict.${v}`)}</Badge>
          ))}
        </div>
      </div>
      {s.total > 0 && (
        <p className="border-b border-slate-100 px-5 py-2 text-xs text-slate-600" data-testid={`migration-static-${iface.key}`}>
          {t("dhcp.migration.staticStats", { total: s.total, inPool: s.in_pool, withoutIp: s.without_ip, ownOptions: s.with_own_options, clientId: s.with_client_id, otherIf: s.mac_on_other_interface })}
        </p>
      )}
      {rows.length === 0 ? (
        <p className="px-5 py-4 text-sm text-slate-500">{onlyAttention ? t("dhcp.migration.nothingToDo") : t("dhcp.migration.noItems")}</p>
      ) : (
        <DataTable bare label={t("dhcp.migration.tableLabel", { name: iface.label || iface.key })} rows={rows} rowKey={(i) => i.id} columns={columns} mobile="list" />
      )}
      {report.details_hidden && s.total > 0 && <p className="border-t border-slate-100 px-5 py-2 text-xs text-slate-500">{t("dhcp.migration.assignmentsHidden", { n: s.total })}</p>}
    </Card>
  );
}

function ReportView({ report, hosts, answer, onApplied }: { report: MigrationReport; hosts: Host[]; answer: MigrationAnswer; onApplied: () => void }) {
  const { t } = useLanguage();
  const [onlyAttention, setOnlyAttention] = useState(true);
  const stats = report.stats;
  const reasons = sortedReasons(report);
  const service = t(`dhcp.migration.target.${report.target}`);
  const host = hosts.find((h) => h.id === answer.host_id);
  // a firewall is one of a pair when another registered firewall carries the same cluster name
  const pair = !!host?.cluster_name && hosts.some((h) => h.id !== host.id && h.cluster_name === host.cluster_name);
  return (
    <div data-testid="migration-report">
      <p className="mb-3 hidden text-sm print:block">{t("dhcp.migration.printHead", { host: host?.name ?? "", service })}</p>
      {onlyAttention && <p className="mb-3 hidden text-sm print:block" data-testid="migration-print-filter">{t("dhcp.migration.printFilter")}</p>}
      <div className="mb-4 flex flex-wrap items-center gap-2" data-testid="migration-summary">
        {MIGRATION_VERDICTS.map((v) => (
          <Badge key={v} tone={VERDICT_TONE[v]}>{report.summary[v] ?? 0} {t(`dhcp.migration.verdict.${v}`)}</Badge>
        ))}
        <span className="text-sm text-slate-600">{t("dhcp.migration.settled", { percent: percentSettled(report) })}</span>
      </div>
      <p className="mb-4 text-sm text-slate-600" data-testid="migration-stats">
        {t("dhcp.migration.stats", { interfaces: stats.enabled_interfaces, ranges: stats.ranges, pools: stats.pools, staticmaps: stats.staticmaps })}
      </p>
      <ul className="mb-4 space-y-1" data-testid="migration-notes">
        {report.notes.map((code) => (
          <li key={code} className={isWarningNote(code) ? "text-sm text-[rgb(var(--tone-warning-text))]" : "text-sm text-slate-700"} data-testid={`migration-note-${code}`}>
            {t(`dhcp.migration.note.${code}`)}
          </li>
        ))}
        {report.details_hidden && <li className="text-sm text-slate-600" data-testid="migration-details-hidden">{t("dhcp.migration.detailsHidden")}</li>}
        {report.values_hidden && <li className="text-sm text-slate-600" data-testid="migration-values-hidden">{t("dhcp.migration.valuesHidden")}</li>}
      </ul>
      <NoDhcpCard report={report} />
      <div className="mb-3 flex flex-wrap items-center gap-3 print:hidden">
        <label className="flex items-center gap-2 text-sm text-slate-700">
          <input type="checkbox" checked={onlyAttention} onChange={(e) => setOnlyAttention(e.target.checked)} />
          {t("dhcp.migration.onlyAttention")}
        </label>
      </div>
      {report.interfaces.length === 0 ? <p className="text-sm text-slate-500">{t("dhcp.migration.noInterfaces")}</p> : report.interfaces.map((iface) => (
        <InterfaceCard key={iface.key} iface={iface} report={report} onlyAttention={onlyAttention} />
      ))}
      {reasons.length > 0 && (
        <Card className="mb-4 print:break-inside-avoid print:border-slate-400 print:shadow-none" data-testid="migration-reasons">
          <h2 className="border-b border-slate-200 px-5 py-3 text-sm font-semibold text-slate-700">{t("dhcp.migration.reasonsTitle")}</h2>
          <ul className="px-5 py-3 text-sm text-slate-700">
            {reasons.map(([code, n]) => (
              <li key={code} className="py-0.5"><span className="font-mono text-xs">{n}×</span> {t(`dhcp.migration.reason.${code}`)}</li>
            ))}
          </ul>
        </Card>
      )}
      <TodoCard report={report} />
      {report.target === "kea" && !report.values_hidden && (
        <MigrationBatchCard key={answer.host_id} hostId={answer.host_id} hostName={host?.name ?? ""} report={report} onApplied={onApplied} />
      )}
      <MigrationIscStep key={`isc-${answer.host_id}-${report.target}`} hostId={answer.host_id} target={report.target} />
      <Card className="mb-4 print:break-inside-avoid print:border-slate-400 print:shadow-none" data-testid="migration-checklist">
        <h2 className="border-b border-slate-200 px-5 py-3 text-sm font-semibold text-slate-700">{t("dhcp.migration.checklistTitle")}</h2>
        <p className="px-5 pt-3 text-xs text-slate-500">{t("dhcp.migration.checklistInfo")}</p>
        <ol className="list-decimal space-y-1 px-9 py-3 text-sm text-slate-700">
          {checklistKeys(pair, report.target).map((key) => <li key={key} data-testid={`migration-step-${key}`}>{t(`dhcp.migration.checklist.${key}`, { service })}</li>)}
        </ol>
      </Card>
    </div>
  );
}

function MigrationContent() {
  const { t, errorMessage } = useLanguage();
  const urlHost = useSearchParams().get("host") ?? "";
  const [hosts, setHosts] = useState<Host[] | null>(null);
  const [hostId, setHostId] = useState("");
  const [target, setTarget] = useState<MigrationTargetService>("kea");
  const [answer, setAnswer] = useState<MigrationAnswer | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const urlHostRef = useRef(urlHost);

  useEffect(() => {
    api.listHosts()
      .then((list) => { setHosts(list); setHostId(list.find((h) => h.id === urlHostRef.current)?.id ?? list[0]?.id ?? ""); })
      .catch((e) => setError(errorMessage(e, "dhcp.migration.loadFailed")));
    // errorMessage changes with the language only
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const begin = useRequestSeq();      // the report and the batch plan of the firewall chosen before must not land under the one chosen now (RV15a M12)
  const load = useCallback(() => {
    if (!hostId) return Promise.resolve();
    const current = begin();
    setLoading(true);
    setError(null);
    return api.getDhcpMigration(hostId, target)
      .then((a) => { if (current()) setAnswer(a); })
      .catch((e) => { if (current()) { setAnswer(null); setError(errorMessage(e, "dhcp.migration.loadFailed")); } })
      .finally(() => { if (current()) setLoading(false); });
  }, [hostId, target, errorMessage, begin]);

  useEffect(() => {
    if (!hostId) return;
    const current = begin();
    setAnswer(null);   // the assignments do not outlive the view, nor a change of firewall
    setLoading(true);
    setError(null);
    api.getDhcpMigration(hostId, target)
      .then((a) => current() && setAnswer(a))
      .catch((e) => current() && setError(errorMessage(e, "dhcp.migration.loadFailed")))
      .finally(() => current() && setLoading(false));
    return () => { begin(); setAnswer(null); };
    // errorMessage changes with the language only; a language switch must not read the firewall again
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hostId, target]);

  const statusText = answer && answer.isc_status !== "ok" ? t(`dhcp.migration.status.${answer.isc_status}`) : null;
  return (
    <div>
      <PrintLogo />
      <PageHeader
        title={t("dhcp.migration.title")}
        info={t("dhcp.migration.info")}
        back={{ href: hostId ? `/network/dhcp?host=${hostId}` : "/network/dhcp", label: t("dhcp.migration.back") }}
        actions={(
          <div className="flex flex-wrap items-center gap-2 print:hidden">
            <Button variant="outline" onClick={() => void load()} disabled={loading || !hostId}><RefreshCw size={16} className={loading ? "animate-spin" : undefined} />{t("common.refresh")}</Button>
            <Button variant="outline" onClick={() => window.print()} disabled={answer?.report == null}><Printer size={16} />{t("dhcp.migration.print")}</Button>
          </div>
        )}
      />
      <div className="mb-5 flex flex-wrap items-end gap-4 print:hidden">
        <div className="min-w-[14rem]">
          <label htmlFor="migration-host" className="mb-1 block text-sm font-medium text-slate-700">{t("dhcp.migration.host")}</label>
          <Select id="migration-host" value={hostId} onChange={(e) => setHostId(e.target.value)} disabled={!hosts?.length}>
            {(hosts ?? []).map((h) => <option key={h.id} value={h.id}>{h.name}</option>)}
          </Select>
        </div>
        <SegmentedControl<MigrationTargetService>
          label={t("dhcp.migration.targetLabel")} value={target} onChange={setTarget}
          options={[{ value: "kea", label: t("dhcp.migration.target.kea") }, { value: "dnsmasq", label: t("dhcp.migration.target.dnsmasq") }]}
        />
      </div>
      {target === "dnsmasq" && <p className="mb-3 text-sm text-slate-600" data-testid="migration-dnsmasq-hint">{t("dhcp.migration.dnsmasqHint")}</p>}
      {error && <p role="alert" className="mb-3 text-sm text-slate-700" data-testid="migration-error">{error}</p>}
      {loading && !answer && <Skeleton className="h-40 w-full" />}
      {statusText && <p className="text-sm text-slate-600" data-testid="migration-status">{statusText}</p>}
      {answer?.report && hosts && <ReportView report={answer.report} hosts={hosts} answer={answer} onApplied={() => void load()} />}
    </div>
  );
}
