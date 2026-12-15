"use client";

// 1.45 K3: the button "Copy configuration to partner now" on the Kea HA card. It opens a dialog that says what the trigger does (the preview of the
// server: who receives, what is copied, what is restarted), asks for the confirmation (tick and the firewall's name, like every change that restarts
// a service) and shows what happened afterwards. The sync is OPNsense's own: `core/hasync_status/restart/...` on this firewall copies EVERY ticked
// sync item to the partner and restarts the service there. Nothing here reads or shows a secret.
import { useApproval } from "@/components/ApprovalRequestDialog";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { FieldGroup, Input } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { useToast } from "@/components/ui/Toast";
import { api } from "@/lib/api";
import { HaSyncPreview, HaSyncResult, blockText } from "@/lib/haSync";
import { riskParams } from "@/lib/networkPreview";
import { useHolds } from "@/lib/usePermissions";
import { AlertTriangle } from "lucide-react";
import { useEffect, useState } from "react";

export function SyncDialog({ hostId, hostName, onClose, onDone }: { hostId: string; hostName: string; onClose: () => void; onDone?: () => void }) {
  const { t, errorMessage } = useLanguage();
  const toast = useToast();
  const approval = useApproval();
  const [plan, setPlan] = useState<HaSyncPreview | null>(null);
  const [result, setResult] = useState<HaSyncResult | null>(null);
  const [acknowledged, setAcknowledged] = useState(false);
  const [typedHost, setTypedHost] = useState("");
  const [busy, setBusy] = useState(false);
  const [asking, setAsking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // The preview is read when the dialog opens; a closed dialog drops the answer
  useEffect(() => {
    let cancelled = false;
    setBusy(true);
    Promise.resolve()
      .then(() => api.previewHaSync(hostId, "kea"))
      .then((p) => !cancelled && setPlan(p))
      .catch((e) => !cancelled && setError(errorMessage(e, "hasync.previewFailed")))
      .finally(() => !cancelled && setBusy(false));
    return () => {
      cancelled = true;
    };
    // errorMessage changes with the language only; a language switch must not read the firewall again
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hostId]);

  const needsConfirm = !!plan?.requires_acknowledgement;
  const canApply = !!plan && plan.can_execute && !busy && (!needsConfirm || (acknowledged && typedHost === hostName));

  async function apply() {
    if (!plan) return;
    setBusy(true);
    setError(null);
    try {
      setAsking(true);
      // the codes of the risks on screen: the server refuses the call when it finds others when it runs
      const shown = plan.risks.map((r) => r.code);
      const out = await approval.guard(() => api.executeHaSync(hostId, "kea", plan.token, acknowledged, shown));
      if (out.pending) return;
      setResult(out.value);
      toast.show(t("hasync.done"), "success");
      onDone?.();
    } catch (e) {
      setError(errorMessage(e, "hasync.applyFailed"));
    } finally {
      setBusy(false);
      setAsking(false);
    }
  }

  return (
    <Modal title={t("hasync.title")} onClose={() => { if (!asking) onClose(); }}>
      <div className="max-h-[70vh] space-y-4 overflow-y-auto pr-1" data-testid="hasync-dialog">
        {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
        {!plan && !error && <p className="text-sm text-slate-500">{t("common.loading")}</p>}
        {plan && !result && !plan.can_execute && (
          // Nothing can be copied from this firewall (it is not the source, or nobody receives): say why and stop. No sentence about "copying to ...", no
          // backup note, no confirmation, no apply button.
          <div className="space-y-4" data-testid="hasync-cannot">
            <p className="text-sm text-slate-700">{t("hasync.cannot", { host: hostName })}</p>
            {plan.blocks.map((b) => (
              <p key={b.code} role="alert" className="rounded-lg border border-red-300 bg-red-50 p-3 text-sm text-red-800">{blockText(t, b)}</p>
            ))}
            <div className="flex justify-end"><Button type="button" onClick={onClose}>{t("common.close")}</Button></div>
          </div>
        )}
        {plan && !result && plan.can_execute && (
          <div className="space-y-4">
            <p className="text-sm text-slate-700">{t("hasync.intro", { host: hostName, partners: plan.receivers.join(", ") || "—" })}</p>
            {plan.risks.length > 0 && (
              <div className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900">
                <p className="mb-1 flex items-center gap-2 font-medium"><AlertTriangle size={16} aria-hidden /> {t("hasync.riskTitle")}</p>
                <ul className="list-disc space-y-1 pl-5">{plan.risks.map((r) => <li key={r.code}>{t(`network.risks.${r.code}`, riskParams(t, r))}</li>)}</ul>
              </div>
            )}
            {plan.warnings.length > 0 && (
              <ul className="list-disc space-y-1 pl-5 text-sm text-slate-600">{plan.warnings.map((w) => <li key={w.code}>{t(`network.warnings.${w.code}`, riskParams(t, w))}</li>)}</ul>
            )}
            <p className="text-xs text-slate-500">{t("hasync.backupNote")}</p>
            {needsConfirm && (
              <div className="space-y-2 rounded-lg border border-slate-200 p-3">
                <label className="flex items-start gap-2 text-sm">
                  <input type="checkbox" className="mt-1" checked={acknowledged} onChange={(e) => setAcknowledged(e.target.checked)} />
                  <span>{t("hasync.ack", { host: hostName, partners: plan.receivers.join(", ") })}</span>
                </label>
                <FieldGroup label={t("network.change.typeHost", { host: hostName })}>
                  <Input value={typedHost} onChange={(e) => setTypedHost(e.target.value)} autoComplete="off" />
                </FieldGroup>
              </div>
            )}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
              <Button type="button" onClick={apply} disabled={!canApply} loading={busy}>{approval.requires([hostId]) ? t("approvals.requestButton") : t("hasync.apply")}</Button>
            </div>
          </div>
        )}
        {result && (
          <div className="space-y-3" data-testid="hasync-result">
            <p className="flex items-center gap-2 text-sm">
              <Badge tone={result.verified ? "success" : "warning"}>{t(result.verified ? "hasync.verified" : "hasync.notVerified")}</Badge>
            </p>
            <ul className="space-y-1 text-sm text-slate-700">
              {result.receivers.map((name) => (
                <li key={name}>{t("hasync.partnerState", { host: name, state: t(`hasync.state.${result.partner_state[name] ?? "unknown"}`) })}</li>
              ))}
            </ul>
            {!result.verified && <p className="text-sm text-amber-700">{t("hasync.mismatch")}</p>}
            <div className="flex justify-end"><Button type="button" onClick={onClose}>{t("common.close")}</Button></div>
          </div>
        )}
      </div>
    </Modal>
  );
}

/** The button; it appears only for a role that may run changes (`hosts.operate`) and never while the page is read-only. */
export function HaSyncNow({ hostId, hostName, readOnly = false, onDone }: { hostId: string; hostName: string; readOnly?: boolean; onDone?: () => void }) {
  const { t } = useLanguage();
  const mayOperate = useHolds("hosts.operate");
  const [open, setOpen] = useState(false);
  if (readOnly || !mayOperate) return null;
  return (
    <div className="px-5 py-3" data-testid="hasync-now">
      <Button type="button" variant="outline" onClick={() => setOpen(true)}>{t("hasync.button")}</Button>
      <p className="pt-1 text-xs text-slate-500">{t("hasync.buttonHint")}</p>
      {open && <SyncDialog hostId={hostId} hostName={hostName} onClose={() => setOpen(false)} onDone={onDone} />}
    </div>
  );
}
