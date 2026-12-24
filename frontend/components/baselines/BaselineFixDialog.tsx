"use client";

import Link from "next/link";
import { AlertTriangle } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { useWhen } from "@/components/baselines/BaselineBits";
import { useApproval } from "@/components/ApprovalRequestDialog";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Loading } from "@/components/ui/Loading";
import { Modal } from "@/components/ui/Modal";
import { Skeleton } from "@/components/ui/Skeleton";
import { api } from "@/lib/api";
import { usePathWords } from "@/components/baselines/BaselineSections";
import { BaselineHostRow, fixFieldLabel, FixPreview, FixResult } from "@/lib/baselines";
import { reviewValue } from "@/lib/reviewValue";

interface Props {
  hostId: string;
  hostName: string;
  /** The objects chosen on the page (ids of the actions of the plan). */
  actionIds: string[];
  onClose: () => void;
  /** Called when something was written, so the page loads again. */
  onDone: () => void;
  /** The person kept what the fix wrote: the page behind makes the comparison again (it still shows the deviation from before the fix). Without it, `onDone` is called. */
  onConfirmed?: () => void;
}

type Step = "checking" | "review" | "done";

/**
 * Fixing a deviation (1.47, A-12): the preview of the chosen objects as the firewall has them now (what is there, what would be written), the risks that need
 * a tick, the block that stops it, the fix, and its confirmation. One firewall at a time: the next firewall with a deviation is offered only after this fix is
 * confirmed, so a series never leaves two firewalls waiting for a confirmation. Nothing here moves the baseline.
 */
export function BaselineFixDialog({ hostId, hostName, actionIds, onClose, onDone, onConfirmed }: Props) {
  const { t, errorMessage } = useLanguage();
  const when = useWhen();
  const words = usePathWords();
  // The FIELD column names a field, it is not a word inside a path: the shared name first ("Active", "Content"), else the path words with a capital (RV21b F-10).
  const fieldName = (field: string) => {
    const own = t(`fields.${field}`);
    if (own !== `fields.${field}`) return own;
    const label = fixFieldLabel(field, words);
    return label.charAt(0).toUpperCase() + label.slice(1);
  };
  const approval = useApproval();
  const [step, setStep] = useState<Step>("checking");
  const [preview, setPreview] = useState<FixPreview | null>(null);
  const [result, setResult] = useState<FixResult | null>(null);
  const [acknowledged, setAcknowledged] = useState(false);
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [next, setNext] = useState<BaselineHostRow[]>([]);

  const check = useCallback(async () => {
    setStep("checking"); setError(null); setAcknowledged(false);
    try {
      setPreview(await api.previewBaselineFix(hostId, actionIds));
    } catch (e) {
      setPreview(null); setError(errorMessage(e, "baselines.fix.previewFailed"));
    }
    setStep("review");
  }, [hostId, actionIds, errorMessage]);

  useEffect(() => { void check(); }, [check]);

  async function run() {
    if (!preview) return;
    setBusy(true); setError(null);
    try {
      const out = await approval.guard(() => api.runBaselineFix(hostId, actionIds, preview.token, acknowledged));
      if (out.pending) { onClose(); return; }
      setResult(out.value); setStep("done"); onDone();
    } catch (e) {
      setError(errorMessage(e, "baselines.fix.runFailed"));
    } finally {
      setBusy(false);
    }
  }

  async function confirm() {
    if (!result) return;
    setBusy(true); setError(null);
    try {
      await api.confirmBaselineFix(hostId, result.fix_id);
      setConfirmed(true); (onConfirmed ?? onDone)();
      api.getBaselines().then((o) => setNext(o.hosts.filter((h) => h.host_id !== hostId && h.state === "drift"))).catch(() => setNext([]));
    } catch (e) {
      setError(errorMessage(e, "baselines.fix.confirmFailed"));
    } finally {
      setBusy(false);
    }
  }

  const blocked = !!preview && !preview.can_execute;
  const canRun = !!preview && preview.can_execute && (!preview.needs_acknowledge || acknowledged) && !busy;
  const pending = !!result && result.needs_confirmation && !confirmed;
  const label = approval.requires([hostId], ["policy"]) ? t("approvals.requestButton") : t("baselines.fix.run");

  return (
    <Modal wide title={t("baselines.fix.title", { name: hostName })} onClose={() => { if (!busy) onClose(); }}>
      <div className="max-h-[75vh] space-y-4 overflow-y-auto pr-1" data-testid="fix-dialog">
        {error && <p role="alert" className="text-sm text-[rgb(var(--tone-danger-text))]">{error}</p>}
        {step === "checking" && (
          <div className="space-y-3" aria-busy="true" data-testid="fix-checking">
            <Loading>{t("baselines.fix.checking")}</Loading>
            <p className="text-xs text-slate-500">{t("baselines.fix.checkingHint", { count: actionIds.length })}</p>
            <Skeleton className="h-16 w-full" /><Skeleton className="h-16 w-full" />
          </div>
        )}

        {step === "review" && preview && (
          <div className="space-y-4">
            <p className="text-sm text-slate-600">{t("baselines.fix.intro", { count: preview.actions.length })}</p>
            {blocked && <p className="flex items-center gap-2 text-sm text-red-700"><AlertTriangle size={16} aria-hidden /> {t("baselines.fix.blocked")}</p>}
            <ul className="space-y-3">
              {preview.actions.map((a) => (
                <li key={a.id} className="rounded-lg border border-slate-200 p-3" data-testid={`fix-action-${a.id}`}>
                  <p className="mb-2 flex flex-wrap items-center gap-2 text-sm font-medium text-slate-900">
                    <Badge tone="neutral">{t(`baselines.fix.kind.${a.kind}`)}</Badge> <span className="break-words">{a.title}</span>
                  </p>
                  {a.blocks.map((b) => <p key={b.code} role="alert" className="mb-2 text-sm text-red-700">{errorMessage(b)}</p>)}
                  {a.risks.map((r) => <p key={r.code} className="mb-2 flex items-start gap-2 text-sm text-amber-800"><AlertTriangle size={16} aria-hidden className="mt-0.5 shrink-0" />{errorMessage(r)}</p>)}
                  {a.fields.length > 0 && (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead className="uppercase text-slate-500"><tr><th className="py-1 pr-3">{t("baselines.fix.field")}</th><th className="py-1 pr-3">{t("baselines.fix.live")}</th><th className="py-1">{t("baselines.fix.desired")}</th></tr></thead>
                        <tbody>
                          {a.fields.map((f) => (
                            <tr key={f.field} className="border-t border-slate-100 align-top">
                              <td className="break-words py-1 pr-3 font-mono">{fieldName(f.field)}</td>
                              <td className="whitespace-pre-wrap break-all py-1 pr-3 font-mono">{f.live === "" ? "—" : reviewValue(t, f.field, f.live)}</td>
                              <td className="whitespace-pre-wrap break-all py-1 font-mono">{f.desired === "" ? "—" : reviewValue(t, f.field, f.desired)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </li>
              ))}
            </ul>
            <p className="text-xs text-slate-500">{t("baselines.fix.window")}</p>
            {preview.needs_acknowledge && (
              <label className="flex items-start gap-2 rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900">
                <input type="checkbox" className="mt-1" checked={acknowledged} onChange={(e) => setAcknowledged(e.target.checked)} />
                <span>{t("baselines.fix.ack", { host: hostName })}</span>
              </label>
            )}
            <div className="flex flex-wrap justify-end gap-2">
              <Button type="button" variant="ghost" onClick={onClose} disabled={busy}>{t("common.cancel")}</Button>
              <Button type="button" variant="outline" onClick={() => void check()} disabled={busy}>{t("baselines.fix.again")}</Button>
              <Button type="button" onClick={run} disabled={!canRun} loading={busy}>{label}</Button>
            </div>
          </div>
        )}

        {step === "review" && !preview && (
          <div className="flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
            <Button type="button" variant="outline" onClick={() => void check()}>{t("baselines.fix.again")}</Button>
          </div>
        )}

        {step === "done" && result && (
          <div className="space-y-3" data-testid="fix-done">
            <p className="flex items-center gap-2 text-sm">
              <Badge tone={result.status === "ok" && (confirmed || !result.needs_confirmation) ? "success" : "warning"}>{t(result.status === "ok" && result.needs_confirmation && !confirmed ? "baselines.fix.status.written" : `baselines.fix.status.${result.status}`)}</Badge>
              {confirmed && <Badge tone="success">{t("baselines.fix.confirmed")}</Badge>}
            </p>
            <ul className="list-disc space-y-1 pl-5 text-sm text-slate-700">
              {result.results.map((r) => <li key={r.id}>{r.title}: {r.written ? t("baselines.fix.written") : t("baselines.fix.unchanged")}</li>)}
            </ul>
            {result.failed && <p role="alert" className="text-sm text-red-700">{t("baselines.fix.failedAt", { title: result.failed.title })} {errorMessage(result.failed)}</p>}
            {pending && (
              <div className="space-y-2 rounded-lg border border-slate-200 p-3">
                <p className="text-sm text-slate-700">{result.revert_deadline ? t("baselines.fix.pendingUntil", { time: when(result.revert_deadline) }) : t("baselines.fix.pending")}</p>
                <Button type="button" onClick={confirm} loading={busy}>{t("baselines.fix.confirm")}</Button>
              </div>
            )}
            {confirmed && <p className="text-sm text-slate-600">{t("baselines.fix.baselineKept")}</p>}
            {confirmed && next.length > 0 && (
              <div data-testid="fix-next" className="space-y-1">
                <p className="text-sm font-medium text-slate-800">{t("baselines.fix.nextTitle")}</p>
                <ul className="list-disc pl-5 text-sm">{next.map((h) => <li key={h.host_id}><Link href={`/baselines/${h.host_id}`} className="text-brand-700 underline">{h.name}</Link></li>)}</ul>
              </div>
            )}
            <div className="flex justify-end"><Button type="button" variant="outline" onClick={onClose} disabled={busy}>{t("common.close")}</Button></div>
          </div>
        )}
      </div>
    </Modal>
  );
}
