"use client";

// CSV export and import of reservations and host overrides (1.44 Phase 2, P2-19), shared by the DHCP page (Kea, dnsmasq, ISC) and the DNS page (Unbound).
// Export: a file per kind; one that holds MAC addresses and device names is offered only with `hosts.leases` (the server audits every export, no content).
// Import: the file is sent to the server, which READS it and answers a verdict per line; nothing is written. "Check and apply" opens the batch dialog
// (P2-06) with the rows - preview, risks, approval, one backup, taking back on a failure are those of every batch. Nothing is deleted by an import.
// The file's cells are shown here and nowhere else: not stored, not put into a URL, not logged.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { InfoTip } from "@/components/ui/Tooltip";
import { api } from "@/lib/api";
import { NETWORK_CHANGED_EVENT } from "@/lib/events";
import type { BatchRequest } from "@/lib/networkBatch";
import { CSV_MAX_BYTES, CsvImportKind, CsvKind, CsvParse, CsvRow, bytesToBase64, csvRowErrorText, errorLines, fileProblem, isPersonal } from "@/lib/networkCsv";
import { useHolds } from "@/lib/usePermissions";
import { Download, Upload } from "lucide-react";
import { useRef, useState } from "react";
import { NetworkBatchModal } from "./NetworkBatchModal";
import { NETWORK_FLAG_FIELDS, flagText } from "@/lib/reviewValue";

const TONE = { new: "success", change: "info", same: "neutral", error: "danger" } as const;

interface Props {
  hostId: string;
  hostName: string;
  /** The kinds this card offers; a kind that cannot be imported ("isc_staticmap") only gets the download. */
  kinds: readonly CsvKind[];
  readOnly: boolean;
  testId: string;
}

function RowWhat({ row, t }: { row: CsvRow; t: (key: string, params?: Record<string, string>) => string }) {
  const shown = (field: string, value: string) => flagText(t, field, value, NETWORK_FLAG_FIELDS.has(field)) ?? value;
  if (row.error) return <span className="text-red-700">{csvRowErrorText(t, row.error)}</span>;
  if (row.verdict === "same") return <span className="text-slate-500">{t("network.csv.unchanged")}</span>;
  if (row.verdict === "new") return <span>{t("network.csv.willAdd")}</span>;
  return <span className="break-all font-mono text-xs">{row.changes.map((c) => `${t(`network.field.${c.field}`)}: ${c.before ? shown(c.field, c.before) : "–"} → ${c.after ? shown(c.field, c.after) : t("network.csv.cleared")}`).join("; ")}</span>;
}

export function CsvCard({ hostId, hostName, kinds, readOnly, testId }: Props) {
  const { t, errorMessage } = useLanguage();
  const holdsLeases = useHolds("hosts.leases");
  const input = useRef<HTMLInputElement>(null);
  const wanted = useRef<CsvImportKind>("dns_host");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);      // the file was written, with a warning
  // The parse belongs to the firewall it was made for: after a switch of the firewall it is gone.
  const [parsed, setParsed] = useState<{ host: string; data: CsvParse } | null>(null);
  // What the dialog was opened with, frozen at the click: the result view of the dialog (unconfirmed rows, sync notice, undo) stays up after the
  // apply, although the parse behind it is dropped then (RV15a H2). Only the dialog's own close ends it.
  const [applying, setApplying] = useState<{ request: BatchRequest; lines?: number[] } | null>(null);
  const [done, setDone] = useState<"verified" | "unverified" | null>(null);
  const shown = parsed && parsed.host === hostId ? parsed.data : null;

  const downloadable = kinds.filter((k) => !isPersonal(k) || holdsLeases);
  const importable = kinds.filter((k): k is CsvImportKind => k !== "isc_staticmap");

  async function download(kind: CsvKind) {
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const { blob, filename, truncated } = await api.exportNetworkCsv(hostId, kind);
      if (truncated) setNotice(t("network.csv.truncated", { max: "5000" }));
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (e) {
      setError(errorMessage(e, "network.csv.exportFailed"));
    } finally {
      setBusy(false);
    }
  }

  async function chosen(file: File | undefined) {
    if (!file) return;
    setError(null);
    setDone(null);
    setParsed(null);
    const problem = fileProblem(file.size);
    if (problem) {
      setError(t(`network.csv.invalid.${problem}`, { limit: String(CSV_MAX_BYTES / 1024) }));
      return;
    }
    setBusy(true);
    try {
      const data = await api.parseNetworkCsv(hostId, wanted.current, bytesToBase64(new Uint8Array(await file.arrayBuffer())));
      setParsed({ host: hostId, data });
    } catch (e) {
      setError(errorMessage(e, "network.csv.parseFailed"));
    } finally {
      setBusy(false);
      if (input.current) input.current.value = "";      // the same file can be chosen again after it was edited
    }
  }

  function pick(kind: CsvImportKind) {
    wanted.current = kind;
    input.current?.click();
  }

  const request = shown?.batch ?? null;
  return (
    <section data-testid={testId}>
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3">
        <h2 className="text-sm font-semibold text-slate-700">
          {t("network.csv.title")}
          <InfoTip text={t("network.csv.limitsInfo", { limit: String(CSV_MAX_BYTES / 1024) })} size={13} className="ml-1 align-middle" />
        </h2>
      </div>
      <div className="space-y-3 px-5 py-3 text-sm">
        <p className="text-slate-600">{t("network.csv.intro")}</p>
        {error && <p role="alert" className="text-red-600" data-testid="csv-error">{error}</p>}
        {notice && <p role="status" className="text-amber-700" data-testid="csv-notice">{notice}</p>}
        <ul className="space-y-2">
          {kinds.map((kind) => (
            <li key={kind} className="flex flex-wrap items-center gap-2" data-testid={`csv-kind-${kind}`}>
              <span className="min-w-48 font-medium text-slate-800">{t(`network.csv.kind.${kind}`)}</span>
              {downloadable.includes(kind) && (
                <Button variant="outline" disabled={busy} onClick={() => void download(kind)} data-testid={`csv-download-${kind}`}>
                  <Download size={16} /> {t("network.csv.download")}
                </Button>
              )}
              {importable.includes(kind as CsvImportKind) && (
                <Button variant="outline" disabled={busy || readOnly} onClick={() => pick(kind as CsvImportKind)} data-testid={`csv-import-${kind}`}>
                  <Upload size={16} /> {t("network.csv.import")}
                </Button>
              )}
              {isPersonal(kind) && !holdsLeases && <span className="text-xs text-slate-500">{t("network.csv.needsLeases")}</span>}
            </li>
          ))}
        </ul>
        {importable.length > 0 && <input ref={input} type="file" accept=".csv,.txt,text/csv,text/plain" className="hidden" data-testid="csv-file" onChange={(e) => void chosen(e.target.files?.[0])} />}
        <p className="text-xs text-slate-500">{t("network.csv.noDelete")}</p>

        {shown && (
          <div className="space-y-2" data-testid="csv-result">
            <p data-testid="csv-summary">
              {t("network.csv.summary", { rows: String(shown.counts.rows), new: String(shown.counts.new), change: String(shown.counts.change), same: String(shown.counts.same), error: String(shown.counts.error) })}
            </p>
            {shown.encoding === "cp1252" && <p className="text-amber-700">{t("network.csv.encodingNote")}</p>}
            {shown.counts.error > 0 && <p className="text-red-700" data-testid="csv-fix-first">{t("network.csv.fixFirst", { lines: errorLines(shown.rows) })}</p>}
            {shown.counts.error === 0 && !request && <p className="text-slate-600">{t("network.csv.nothingToDo")}</p>}
            <div className="overflow-x-auto">
              <table className="w-full text-left" data-testid="csv-rows">
                <thead className="text-xs uppercase text-slate-500">
                  <tr>
                    <th className="py-1 pr-3">{t("network.batch.col.line")}</th>
                    <th className="py-1 pr-3">{t("network.csv.col.object")}</th>
                    <th className="py-1 pr-3">{t("network.batch.col.what")}</th>
                    <th className="py-1">{t("network.batch.col.state")}</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.rows.map((row) => (
                    <tr key={row.line} className="border-t border-slate-100 align-top" data-testid={`csv-row-${row.line}`}>
                      <td className="py-1 pr-3 text-slate-500">{row.line}</td>
                      <td className="break-all py-1 pr-3 font-mono text-xs">{row.label || "–"}</td>
                      <td className="py-1 pr-3"><RowWhat row={row} t={t} /></td>
                      <td className="py-1"><Badge tone={TONE[row.verdict]}>{t(`network.batch.verdict.${row.verdict}`)}</Badge></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="flex justify-end gap-2">
              <Button variant="ghost" onClick={() => setParsed(null)}>{t("network.csv.discard")}</Button>
              {request && (
                <Button disabled={readOnly} onClick={() => setApplying({ request, lines: shown?.lines })} data-testid="csv-apply">{t("network.csv.apply")}</Button>
              )}
            </div>
          </div>
        )}
        {done === "verified" && <p className="text-emerald-700" data-testid="csv-done">{t("network.csv.done")}</p>}
        {done === "unverified" && <p role="status" className="text-amber-700" data-testid="csv-done-unverified">{t("network.csv.doneUnverified")}</p>}
      </div>
      {applying && (
        <NetworkBatchModal
          hostId={hostId}
          hostName={hostName}
          request={applying.request}
          lines={applying.lines}
          onClose={() => setApplying(null)}
          onDone={(result) => {
            // The firewall holds the rows now: the verdicts of the file are out of date, and the page reads the inventory again.
            setParsed(null);
            setDone(result?.verified === false ? "unverified" : "verified");
            window.dispatchEvent(new CustomEvent(NETWORK_CHANGED_EVENT));
          }}
        />
      )}
    </section>
  );
}
