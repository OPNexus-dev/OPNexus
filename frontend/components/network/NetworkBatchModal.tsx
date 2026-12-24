"use client";

import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { FieldGroup, Input } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { useToast } from "@/components/ui/Toast";
import { useApproval } from "@/components/ApprovalRequestDialog";
import { areasOfNetworkBatch } from "@/lib/approvalAreas";
import { HaSyncNotice } from "@/components/network/HaSyncNow";
import { api } from "@/lib/api";
import {
  BatchGroup,
  BatchPreview,
  BatchRequest,
  BatchResult,
  batchParams,
  batchTooBig,
  canApplyBatch,
  groupWhere,
  inverseBatch,
  rowErrorText,
  rowNumber,
  rowSummary,
  shownRiskCodes,
  throttleWait,
} from "@/lib/networkBatch";
import { runMarked } from "@/lib/networkUndo";
import { AlertTriangle } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { flagText, isCheckField } from "@/lib/reviewValue";

interface Props {
  hostId: string;
  hostName: string;
  /** The rows. A package that builds them (the CSV import, a migration, an undo) fills `source` and `label` too. */
  request: BatchRequest;
  /** A line above the rows that says what this batch is (the counter-change to an earlier batch, P2-21). */
  banner?: string;
  onClose: () => void;
  /** What each row is called instead of its position: the line of the file for a CSV import (P2-19), in the order of `request.items`. */
  lines?: number[];
  /** Called after a batch was applied (written and applied; it may still be "unverified"), so the page reloads its inventory. Gets the result: whether it was verified decides the colour of what the caller says afterwards. The caller must NOT close the dialog here (RV15a H2): the result view with the unconfirmed rows, the sync notice and "Undo" is what comes next; only `onClose` closes it. */
  onDone: (result?: BatchResult) => void;
  /** 1.45 K2: a batch asked with `defer_apply` is written but NOT applied: the caller (the HA setup) takes it from here (`api.applyNetworkBatch`). Called after `onDone`. */
  onSaved?: (result: BatchResult) => void;
}

type Step = "checking" | "review" | "done";

type Tr = (key: string, params?: Record<string, string>) => string;

function Findings({ t, groups, tone, prefix, title, lines }: { t: Tr; groups: BatchGroup[]; tone: "red" | "amber" | "slate"; prefix: "blocks" | "risks" | "warnings"; title: string; lines?: number[] }) {
  if (groups.length === 0) return null;
  const box = tone === "red" ? "border-red-300 bg-red-50 text-red-800" : tone === "amber" ? "border-amber-300 bg-amber-50 text-amber-900" : "border-slate-200 bg-slate-50 text-slate-700";
  return (
    <div className={`rounded-lg border p-3 text-sm ${box}`} data-testid={`batch-${prefix}`}>
      <p className="mb-1 flex items-center gap-2 font-medium">
        {tone !== "slate" && <AlertTriangle size={16} aria-hidden />} {title}
      </p>
      <ul className="list-disc space-y-1 pl-5">
        {groups.map((g) => (
          <li key={g.code} data-testid={`batch-${prefix}-${g.code}`}>
            {t(`network.${prefix}.${g.code}`, batchParams(t, g))} <span className="text-xs opacity-75">({groupWhere(t, g, lines)})</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

const TONE = { new: "success", change: "info", same: "neutral", error: "danger" } as const;

/**
 * The review and the apply of a batch change of ONE firewall (1.44 Phase 2, P2-06). Not reachable from any menu yet: the packages that build batches
 * (P2-19 CSV import, P2-20) mount it. It never builds a row itself and never writes anything on its own: the preview is read-only, the apply goes
 * through the approval duty like a single change, and a risk needs the same acknowledgement (the firewall's name typed).
 */
function BatchDialog({ hostId, hostName, request, lines, banner, onClose, onDone, onSaved, onUndo }: Props & { onUndo?: (request: BatchRequest) => void }) {
  const { t, errorMessage } = useLanguage();
  const toast = useToast();
  const approval = useApproval();
  const [asking, setAsking] = useState(false);          // while the request dialog is open this one must not close with it
  const [step, setStep] = useState<Step>("checking");
  const [plan, setPlan] = useState<BatchPreview | null>(null);
  const [result, setResult] = useState<BatchResult | null>(null);
  const [acknowledged, setAcknowledged] = useState(false);
  const [typedHost, setTypedHost] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [wait, setWait] = useState<number | null>(null);

  const check = useCallback(async () => {
    const tooBig = batchTooBig(request.items);
    if (tooBig) {
      setError(t(`network.batch.invalid.${tooBig}`, { limit: "100" }));
      setStep("review");
      return;
    }
    setBusy(true);
    setError(null);
    setWait(null);
    setStep("checking");
    try {
      setPlan(await api.previewNetworkBatch(hostId, request));
      setAcknowledged(false);
      setTypedHost("");
    } catch (e) {
      setWait(throttleWait(e));
      setError(errorMessage(e, "network.batch.previewFailed"));
    } finally {
      setBusy(false);
      setStep("review");
    }
  }, [hostId, request, errorMessage, t]);

  useEffect(() => {
    void check();
    // The batch is checked once when the dialog opens; "check again" is a button.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function apply() {
    if (!plan?.token) return;
    setBusy(true);
    setError(null);
    setAsking(true);
    try {
      // The codes of the risks on screen: the server wants exactly the ones it finds when it runs (NETWORK_ACK_STALE).
      const shown = shownRiskCodes(plan);
      const out = await approval.guard(() => runMarked((undoOf) => api.executeNetworkBatch(hostId, undoOf ? { ...request, undo_of: undoOf } : { ...request, undo_of: undefined }, plan.token as string, acknowledged, shown), request.undo_of));
      if (out.pending) return;
      setResult(out.value);
      setStep("done");
      toast.show(t(out.value.status === "saved" ? "network.batch.savedToast" : "network.batch.applied"), out.value.verified && out.value.status !== "saved" ? "success" : "info");
      onDone(out.value);
      if (out.value.status === "saved") onSaved?.(out.value);
    } catch (e) {
      setError(errorMessage(e, "network.batch.applyFailed"));
    } finally {
      setBusy(false);
      setAsking(false);
    }
  }

  const hasError = !!plan && plan.counts.error > 0;
  const needsAck = !!plan?.requires_acknowledgement;
  const canApply = canApplyBatch(plan, { busy, acknowledged, typedHost, hostName });
  // The way back of the whole batch: a new batch (nothing is sent from here), held to the same preview, confirmation and approval.
  const saved = result?.status === "saved";
  const undo = onUndo && plan && result && !saved ? inverseBatch(plan, result, t("network.batch.undoLabel", { label: request.label ?? "" })) : null;

  return (
    <Modal wide title={t("network.batch.title")} onClose={() => { if (!asking && !busy) onClose(); }}>
      <div className="max-h-[75vh] space-y-4 overflow-y-auto pr-1">
        {banner && step !== "done" && <p className="text-xs font-medium text-slate-600" data-testid="batch-undo-banner">{banner}</p>}
        {error && <p role="alert" className="text-sm text-red-600" data-testid="batch-error">{error}</p>}
        {wait !== null && <p className="text-sm text-slate-600">{t("network.batch.retryLater", { wait: String(wait) })}</p>}

        {step === "checking" && <p className="text-sm text-slate-500">{t("network.batch.checking")}</p>}

        {step === "review" && plan && (
          <div className="space-y-4">
            <p className="text-sm text-slate-600" data-testid="batch-summary">
              {t("network.batch.summary", { rows: String(plan.counts.rows), new: String(plan.counts.new), change: String(plan.counts.change), same: String(plan.counts.same), error: String(plan.counts.error) })}
            </p>
            {hasError && <p className="text-sm text-red-700">{t("network.batch.errorsFirst")}</p>}
            {!hasError && plan.counts.writes === 0 && <p className="text-sm text-slate-500">{t("network.batch.nothing")}</p>}
            <Findings t={t} groups={plan.blocks} tone="red" prefix="blocks" title={t("network.batch.blocksTitle")} lines={lines} />
            <Findings t={t} groups={plan.risks} tone="amber" prefix="risks" title={t("network.batch.risksTitle")} lines={lines} />
            <Findings t={t} groups={plan.warnings} tone="slate" prefix="warnings" title={t("network.batch.warningsTitle")} lines={lines} />
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm" data-testid="batch-rows">
                <thead className="text-xs uppercase text-slate-500">
                  <tr>
                    <th className="py-1 pr-3">{t(lines ? "network.batch.col.line" : "network.batch.col.row")}</th>
                    <th className="py-1 pr-3">{t("network.batch.col.object")}</th>
                    <th className="py-1 pr-3">{t("network.batch.col.what")}</th>
                    <th className="py-1">{t("network.batch.col.state")}</th>
                  </tr>
                </thead>
                <tbody>
                  {plan.rows.map((row) => (
                    <tr key={row.index} className="border-t border-slate-100 align-top" data-testid={`batch-row-${row.index}`}>
                      <td className="py-1 pr-3 text-slate-500">{lines?.[row.index] ?? rowNumber(row.index)}</td>
                      <td className="py-1 pr-3">{t(`network.batch.action.${row.action}`)} · {t(`network.kinds.${row.kind}`)}</td>
                      <td className="break-all py-1 pr-3 font-mono text-xs">
                        {row.error ? <span className="text-red-700">{rowErrorText(t, row.error)}</span> : rowSummary(row, (f) => t(`network.field.${f}`), t("network.batch.cleared"), (f, v) => flagText(t, f, v, isCheckField(row.kind, f))) || "–"}
                        {row.ref && <span className="block text-slate-500">{t("network.batch.refTo", { index: String(rowNumber(row.ref.index)) })}</span>}
                      </td>
                      <td className="py-1"><Badge tone={TONE[row.verdict]}>{t(`network.batch.verdict.${row.verdict}`)}</Badge></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="text-xs text-slate-500">{t("network.batch.budget", { seconds: String(plan.budget_s) })}</p>
            {needsAck && (
              <div className="space-y-2 rounded-lg border border-slate-200 p-3">
                <label className="flex items-start gap-2 text-sm">
                  <input type="checkbox" className="mt-1" checked={acknowledged} onChange={(e) => setAcknowledged(e.target.checked)} />
                  <span>{t("network.batch.ack", { host: hostName })}</span>
                </label>
                <FieldGroup label={t("network.change.typeHost", { host: hostName })}>
                  <Input value={typedHost} onChange={(e) => setTypedHost(e.target.value)} autoComplete="off" />
                </FieldGroup>
              </div>
            )}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="ghost" onClick={onClose} disabled={busy}>{t("common.cancel")}</Button>
              <Button type="button" variant="outline" onClick={() => void check()} disabled={busy}>{t("network.batch.restart")}</Button>
              <Button type="button" onClick={apply} disabled={!canApply} loading={busy}>
                {approval.requires([hostId], areasOfNetworkBatch(request.items)) ? t("approvals.requestButton") : t("network.batch.apply")}
              </Button>
            </div>
          </div>
        )}

        {step === "review" && !plan && (
          <div className="flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
            <Button type="button" variant="outline" onClick={() => void check()} disabled={busy}>{t("network.batch.restart")}</Button>
          </div>
        )}

        {step === "done" && result && (
          <div className="space-y-3" data-testid="batch-done">
            <p className="flex items-center gap-2 text-sm">
              <Badge tone={saved ? "info" : result.verified ? "success" : "warning"}>
                {saved ? t("network.batch.doneSaved") : result.verified ? t("network.batch.doneOk") : t("network.batch.doneUnverified", { count: String(result.unverified_rows.length) })}
              </Badge>
            </p>
            {saved && <p className="text-sm text-slate-600" data-testid="batch-saved-hint">{t("network.batch.savedHint")}</p>}
            {!result.verified && <p className="text-sm text-amber-700">{t("network.batch.unverifiedRows", { rows: result.unverified_rows.map((i) => lines?.[i] ?? rowNumber(i)).join(", ") })}</p>}
            <HaSyncNotice hostId={hostId} hostName={hostName} hints={result.ha_sync} onSynced={() => onDone()} />
            <p className="text-xs text-slate-500">{t("network.batch.doneRows", { count: String(result.rows.length), id: result.backup_id })}</p>
            <table className="w-full text-left text-sm" data-testid="batch-result-rows">
              <thead className="text-xs uppercase text-slate-500">
                <tr>
                  <th className="py-1 pr-3">{t("network.batch.col.row")}</th>
                  <th className="py-1 pr-3">{t("network.batch.col.object")}</th>
                  <th className="py-1">{t("network.batch.col.result")}</th>
                </tr>
              </thead>
              <tbody>
                {result.rows.map((r) => (
                  <tr key={r.index} className="border-t border-slate-100 align-top" data-testid={`batch-result-${r.index}`}>
                    <td className="py-1 pr-3 text-slate-500">{lines?.[r.index] ?? rowNumber(r.index)}</td>
                    <td className="py-1 pr-3">{t(`network.batch.action.${r.action}`)} · {t(`network.kinds.${r.kind}`)}</td>
                    <td className="py-1">
                      <Badge tone={r.verified === true ? "success" : r.verified === false ? "warning" : "neutral"}>{t(`network.batch.result.${r.verified === true ? "ok" : r.verified === false ? "mismatch" : "unchecked"}`)}</Badge>
                      {r.verified === false && r.mismatches.length > 0 && <span className="ml-2 break-all font-mono text-xs text-slate-500">{r.mismatches.map((f) => t(`network.field.${f}`)).join(", ")}</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {undo && (
              <div className="space-y-2 rounded-lg border border-slate-200 p-3" data-testid="batch-undo">
                <p className="text-sm text-slate-600">{t("network.batch.undoHint")}</p>
                <Button type="button" variant="outline" onClick={() => onUndo?.(undo)}>{t("network.batch.undo")}</Button>
              </div>
            )}
            <div className="flex justify-end">
              <Button type="button" onClick={onClose}>{t("common.close")}</Button>
            </div>
          </div>
        )}
      </div>
    </Modal>
  );
}

/**
 * The batch dialog. After a batch the result lists every row and offers "Undo" for the whole batch: that opens the dialog again with the counter-batch
 * (source "undo"), so it is previewed, confirmed and approved like any batch and leaves its own history entry (P2-21).
 */
export function NetworkBatchModal(props: Props) {
  const { t } = useLanguage();
  const [undone, setUndone] = useState<{ request: BatchRequest; round: number } | null>(null);
  if (!undone) return <BatchDialog {...props} onUndo={(request) => setUndone({ request, round: 1 })} />;
  return (
    <BatchDialog
      key={undone.round}
      {...props}
      lines={undefined}
      request={undone.request}
      banner={t("network.batch.undoBanner")}
      onUndo={(request) => setUndone({ request, round: undone.round + 1 })}
    />
  );
}
