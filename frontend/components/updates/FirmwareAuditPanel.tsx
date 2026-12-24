"use client";

// Update Center, tab "Check and log" (1.47, B-8). Per firewall: when and how the last update that OPNexus started ended (with the stored,
// redacted log) and the check before the next one. Reads OPNexus' own database; only the check reads the firewall, and only when asked.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Column, DataTable } from "@/components/ui/DataTable";
import { EmptyState } from "@/components/ui/EmptyState";
import { Spinner } from "@/components/ui/Spinner";
import { InfoTip, Tooltip } from "@/components/ui/Tooltip";
import { api, Host } from "@/lib/api";
import {
  CheckStatus, FirmwareChecklist, FirmwareRunDetail, FirmwareRunSummary, itemText, OUTCOME_TONE, tailLines,
} from "@/lib/firmwareAudit";
import { AlertTriangle, CheckCircle2, CircleHelp, Info, ListChecks, Server, XCircle } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";

const TAIL = 12;

const STATUS_ICON: Record<CheckStatus, { icon: typeof Info; className: string; label: string }> = {
  ok: { icon: CheckCircle2, className: "text-emerald-600", label: "updates.audit.status.ok" },
  warn: { icon: AlertTriangle, className: "text-amber-600", label: "updates.audit.status.warn" },
  fail: { icon: XCircle, className: "text-red-600", label: "updates.audit.status.fail" },
  unknown: { icon: CircleHelp, className: "text-slate-500", label: "updates.audit.status.unknown" },
  info: { icon: Info, className: "text-sky-600", label: "updates.audit.status.info" },
};

function Outcome({ run }: { run: FirmwareRunSummary }) {
  const { t } = useLanguage();
  const tip = run.outcome === "no_log" || run.outcome === "lost" || run.outcome === "timeout" ? t(`updates.audit.outcomeTip.${run.outcome}`) : null;
  const badge = <Badge tone={OUTCOME_TONE[run.outcome]}>{t(`updates.audit.outcome.${run.outcome}`)}</Badge>;
  return tip ? <Tooltip content={tip} focusable>{badge}</Tooltip> : badge;
}

function Checklist({ host }: { host: Host }) {
  const { t, errorMessage, locale } = useLanguage();
  const [result, setResult] = useState<FirmwareChecklist | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const mounted = useRef(true);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);

  async function run() {
    setBusy(true);
    setError(null);
    try {
      const body = await api.firmwareChecklist(host.id);
      if (mounted.current) setResult(body);
    } catch (e) {
      if (mounted.current) setError(errorMessage(e, "updates.audit.checkFailed"));
    } finally {
      if (mounted.current) setBusy(false);
    }
  }

  return (
    <section aria-label={t("updates.audit.checkTitle")} className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-sm font-semibold text-slate-800">{t("updates.audit.checkTitle")}</h3>
        <InfoTip text={t("updates.audit.checkTip")} size={13} />
        <Button variant="secondary" disabled={busy || !host.enabled} onClick={() => void run()}>
          {busy ? <Spinner size={13} /> : <ListChecks size={14} />}{result ? t("updates.audit.checkAgain") : t("updates.audit.checkRun")}
        </Button>
        {result && <span className="text-xs text-slate-400">{new Date(result.checked_at).toLocaleString(locale)}</span>}
      </div>
      {error && <p role="alert" className="text-sm text-red-700">{error}</p>}
      {result && (
        <ul className="space-y-1.5 text-sm">
          {result.items.map((item) => {
            const s = STATUS_ICON[item.status];
            const Icon = s.icon;
            return (
              <li key={item.key} className="flex items-start gap-2">
                <Icon size={16} className={`mt-0.5 shrink-0 ${s.className}`} aria-label={t(s.label)} />
                <span>{itemText(item, t)}</span>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

function RunLog({ host, latest }: { host: Host; latest: FirmwareRunSummary | undefined }) {
  const { t, errorMessage, locale } = useLanguage();
  const [runs, setRuns] = useState<FirmwareRunSummary[] | null>(null);
  const [shown, setShown] = useState<FirmwareRunDetail | null>(null);
  const [full, setFull] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const mounted = useRef(true);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);

  const open = useCallback(async (id: string) => {
    setFull(false);
    try {
      const run = await api.firmwareRun(host.id, id);
      if (mounted.current) { setShown(run); setError(null); }
    } catch (e) {
      if (mounted.current) setError(errorMessage(e, "updates.audit.logFailed"));
    }
  }, [host.id, errorMessage]);

  useEffect(() => {
    let live = true;
    api.firmwareRuns(host.id).then((list) => {
      if (!live) return;
      setRuns(list);
      if (list[0]) void open(list[0].id);
    }).catch((e) => { if (live) setError(errorMessage(e, "updates.audit.logFailed")); });
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps -- loaded once when the row opens
  }, [host.id]);

  const tail = shown ? tailLines(shown.log, TAIL) : null;
  return (
    <section aria-label={t("updates.audit.logTitle")} className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-sm font-semibold text-slate-800">{t("updates.audit.logTitle")}</h3>
        <InfoTip text={t("updates.audit.logTip")} size={13} />
      </div>
      {error && <p role="alert" className="text-sm text-red-700">{error}</p>}
      {runs === null && !error && <p className="inline-flex items-center gap-2 text-sm text-slate-400"><Spinner size={13} />{t("updates.audit.loading")}</p>}
      {runs?.length === 0 && <p className="text-sm text-slate-500">{latest ? t("updates.audit.noRuns") : t("updates.audit.noRunsYet")}</p>}
      {runs && runs.length > 1 && (
        <div className="flex flex-wrap gap-1.5" role="group" aria-label={t("updates.audit.runsLabel")}>
          {runs.map((run) => (
            <Button key={run.id} variant={shown?.id === run.id ? "secondary" : "ghost"} className="px-2 py-1 text-xs" aria-pressed={shown?.id === run.id} onClick={() => void open(run.id)}>
              {new Date(run.started_at).toLocaleString(locale)} · {t(`updates.audit.outcome.${run.outcome}`)}
            </Button>
          ))}
        </div>
      )}
      {shown && tail && (
        <div className="space-y-2">
          <p className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-500">
            <span>{shown.action === "major_update" ? t("updates.labelMajor") : t("updates.labelUpdate")} · {shown.actor}{shown.version_before ? ` · ${shown.version_before}` : ""}</span>
            <Outcome run={shown} />
            {shown.redactions > 0 && <span>{t("updates.audit.redacted", { count: shown.redactions })}</span>}
            {shown.truncated && <span>{t("updates.audit.truncated", { chars: shown.log_chars })}</span>}
          </p>
          {shown.log === "" ? <p className="text-sm text-slate-500">{t("updates.audit.emptyLog")}</p> : (
            <>
              {!full && tail.hidden > 0 && <p className="text-xs text-slate-400">{t("updates.audit.hiddenLines", { count: tail.hidden })}</p>}
              <pre data-testid="run-log" className="max-h-[50vh] overflow-auto whitespace-pre-wrap break-all rounded-xl bg-slate-950 p-3 text-xs text-slate-100">{full ? shown.log : tail.text}</pre>
              {tail.hidden > 0 && <Button variant="ghost" className="px-2" aria-expanded={full} onClick={() => setFull(!full)}>{full ? t("updates.audit.showLess") : t("updates.audit.showAll")}</Button>}
            </>
          )}
        </div>
      )}
    </section>
  );
}

export function FirmwareAuditPanel({ hosts }: { hosts: Host[] | null }) {
  const { t, locale } = useLanguage();
  const [latest, setLatest] = useState<Record<string, FirmwareRunSummary> | null>(null);
  const [error, setError] = useState(false);

  useEffect(() => {
    let live = true;
    api.firmwareLatestRuns()
      .then((list) => { if (live) setLatest(Object.fromEntries(list.map((r) => [r.host_id, r]))); })
      .catch(() => { if (live) setError(true); });
    return () => { live = false; };
  }, []);

  if (hosts === null) return <p className="inline-flex items-center gap-2 text-sm text-slate-400"><Spinner size={14} />{t("updates.fleetLoading")}</p>;
  if (hosts.length === 0) return <EmptyState icon={Server} title={t("drift.noHosts")} />;

  const columns: Column<Host>[] = [
    { key: "name", header: t("updates.audit.colFirewall"), priority: "primary", isTitle: true, sortable: true, sortValue: (h) => h.name,
      cell: (h) => <span className="font-medium">{h.name}{h.cluster_name ? <span className="ml-2 text-xs font-normal text-slate-400">{h.cluster_name}</span> : null}</span> },
    { key: "last", header: t("updates.audit.colLast"), priority: "high", sortable: true, sortValue: (h) => latest?.[h.id]?.started_at ?? "",
      cell: (h) => {
        const run = latest?.[h.id];
        if (latest === null) return error ? "—" : <Spinner size={12} />;
        return run ? <span>{new Date(run.started_at).toLocaleString(locale)} · {run.action === "major_update" ? t("updates.labelMajor") : t("updates.labelUpdate")}</span> : <span className="text-slate-400">{t("updates.audit.none")}</span>;
      } },
    { key: "outcome", header: t("updates.audit.colOutcome"), priority: "high",
      cell: (h) => { const run = latest?.[h.id]; return run ? <Outcome run={run} /> : null; } },
  ];

  return (
    <div className="space-y-3">
      {error && <p role="alert" className="rounded-xl bg-red-50 px-4 py-3 text-sm text-red-700">{t("updates.audit.latestFailed")}</p>}
      <DataTable
        rows={hosts}
        rowKey={(h) => h.id}
        columns={columns}
        label={t("updates.audit.tableLabel")}
        mobile="cards"
        detail={{ render: (h) => (
          <div className="grid gap-6 p-4 lg:grid-cols-2">
            <Checklist host={h} />
            <RunLog host={h} latest={latest?.[h.id]} />
          </div>
        ) }}
      />
    </div>
  );
}
