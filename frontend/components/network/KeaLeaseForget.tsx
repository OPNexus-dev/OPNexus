"use client";

// 1.46 K6: "Forget lease" of the lease table (Kea only). The dialog asks the server what the deletion does (the preview: no MAC address, no name), says plainly
// that it cannot be undone and asks for the confirmation EVERY time (tick and the firewall's name). The lease is read from the firewall and deleted there
// (`kea/leases4/delLease`); nothing of it is kept here or on the server.
// On a Kea pair the partner keeps the lease and gives it back at its next sync (measured, 1.46): the result then says so and offers a SECOND, own deletion
// on the partner (the same dialog for the same address: its own preview, confirmation, audit entry and approval).
import { useApproval } from "@/components/ApprovalRequestDialog";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { FieldGroup, Input } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { useToast } from "@/components/ui/Toast";
import { api } from "@/lib/api";
import type { KeaLeasePreview, KeaLeaseResult } from "@/lib/keaLease";
import { riskParams } from "@/lib/networkPreview";
import { AlertTriangle } from "lucide-react";
import { useEffect, useState } from "react";

/** The head of the result. The lease of THIS firewall decides first (still in the table, or not readable: "not verified"). When it is gone, the badge says what is open
 *  in the pair, in words that are true for each case (live test H, F-H3): the partner still has the lease, it holds the address for another device (the lease forgotten
 *  here is gone, the address is not free), or it could not be checked (nothing is claimed about it). */
function badgeKey(result: KeaLeaseResult): string {
  if (result.verified) return "leaseDelete.verified";
  const found = result.mismatches;
  if (found.some((m) => m === "still_present" || m === "unreadable")) return "leaseDelete.notVerified";
  if (found.includes("partner_other_device")) return "leaseDelete.otherDevice";
  if (found.includes("partner_still_has")) return "leaseDelete.localOnly";
  if (found.includes("partner_not_checked")) return "leaseDelete.localNotChecked";
  return "leaseDelete.notVerified";
}

export function KeaLeaseForget({ hostId, hostName, address, onClose, onDone }: { hostId: string; hostName: string; address: string; onClose: () => void; onDone?: () => void }) {
  const { t, errorMessage } = useLanguage();
  const toast = useToast();
  const approval = useApproval();
  const [plan, setPlan] = useState<KeaLeasePreview | null>(null);
  const [result, setResult] = useState<KeaLeaseResult | null>(null);
  const [acknowledged, setAcknowledged] = useState(false);
  const [typedHost, setTypedHost] = useState("");
  const [busy, setBusy] = useState(false);
  const [asking, setAsking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [onPartner, setOnPartner] = useState(false);
  // The preview is read when the dialog opens; a closed dialog drops the answer
  useEffect(() => {
    let cancelled = false;
    setBusy(true);
    Promise.resolve()
      .then(() => api.previewKeaLeaseDelete(hostId, address))
      .then((p) => !cancelled && setPlan(p))
      .catch((e) => !cancelled && setError(errorMessage(e, "leaseDelete.previewFailed")))
      .finally(() => !cancelled && setBusy(false));
    return () => {
      cancelled = true;
    };
    // errorMessage changes with the language only; a language switch must not read the firewall again
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hostId, address]);

  const canApply = !!plan && plan.can_execute && !busy && acknowledged && typedHost === hostName;

  async function apply() {
    if (!plan) return;
    setBusy(true);
    setError(null);
    try {
      setAsking(true);
      // the codes of the risks on screen: the server refuses the call when it finds others when it runs
      const shown = plan.risks.map((r) => r.code);
      const out = await approval.guard(() => api.executeKeaLeaseDelete(hostId, address, plan.token, acknowledged, shown));
      if (out.pending) return;
      setResult(out.value);
      // The server answers 200 also when the lease is still there after the call (`verified: false`): the toast must not say it is gone (RV15a N8).
      if (out.value.verified) toast.show(t("leaseDelete.done"), "success");
      else toast.show(t(badgeKey(out.value)), "info");
      onDone?.();
    } catch (e) {
      setError(errorMessage(e, "leaseDelete.applyFailed"));
    } finally {
      setBusy(false);
      setAsking(false);
    }
  }

  // the second deletion: the same dialog on the partner (it replaces this one; closing it closes everything)
  if (onPartner && result?.partner) {
    return <KeaLeaseForget hostId={result.partner.host_id} hostName={result.partner.host_name} address={result.address} onClose={onClose} onDone={onDone} />;
  }

  return (
    <Modal title={t("leaseDelete.title")} onClose={() => { if (!asking) onClose(); }}>
      <div className="max-h-[70vh] space-y-4 overflow-y-auto pr-1" data-testid="lease-forget-dialog">
        {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
        {!plan && !error && <p className="text-sm text-slate-500">{t("common.loading")}</p>}
        {plan && !result && !plan.can_execute && (
          <div className="space-y-4" data-testid="lease-forget-cannot">
            <p className="text-sm text-slate-700">{t("leaseDelete.cannot")}</p>
            {plan.blocks.map((b) => (
              <p key={b.code} role="alert" className="rounded-lg border border-red-300 bg-red-50 p-3 text-sm text-red-800">{t(`network.blocks.${b.code}`, riskParams(t, b))}</p>
            ))}
            <div className="flex justify-end"><Button type="button" onClick={onClose}>{t("common.close")}</Button></div>
          </div>
        )}
        {plan && !result && plan.can_execute && (
          <div className="space-y-4">
            <p className="text-sm text-slate-700">{t("leaseDelete.intro", { host: hostName, address: plan.address })}</p>
            <div className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900">
              <p className="mb-1 flex items-center gap-2 font-medium"><AlertTriangle size={16} aria-hidden /> {t("leaseDelete.riskTitle")}</p>
              <ul className="list-disc space-y-1 pl-5">{plan.risks.map((r) => <li key={r.code}>{t(`network.risks.${r.code}`, riskParams(t, r))}</li>)}</ul>
            </div>
            {plan.warnings.length > 0 && (
              <ul className="list-disc space-y-1 pl-5 text-sm text-slate-600">{plan.warnings.map((w) => <li key={w.code}>{t(`network.warnings.${w.code}`, riskParams(t, w))}</li>)}</ul>
            )}
            <div className="space-y-2 rounded-lg border border-slate-200 p-3">
              <label className="flex items-start gap-2 text-sm">
                <input type="checkbox" className="mt-1" checked={acknowledged} onChange={(e) => setAcknowledged(e.target.checked)} />
                <span>{t("leaseDelete.ack", { host: hostName })}</span>
              </label>
              <FieldGroup label={t("network.change.typeHost", { host: hostName })}>
                <Input value={typedHost} onChange={(e) => setTypedHost(e.target.value)} autoComplete="off" />
              </FieldGroup>
            </div>
            <div className="flex justify-end gap-2">
              <Button type="button" variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
              <Button type="button" variant="danger" onClick={apply} disabled={!canApply} loading={busy}>{approval.requires([hostId], "network") ? t("approvals.requestButton") : t("leaseDelete.apply")}</Button>
            </div>
          </div>
        )}
        {result && (
          <div className="space-y-3" data-testid="lease-forget-result">
            <p className="flex items-center gap-2 text-sm">
              <Badge tone={result.verified ? "success" : "warning"}>{t(badgeKey(result))}</Badge>
            </p>
            {result.mismatches.includes("partner_still_has") && result.partner && (
              <p role="status" className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900" data-testid="lease-forget-partner">{t("leaseDelete.partnerStillHas", { partner: result.partner.host_name })}</p>
            )}
            {result.mismatches.includes("partner_other_device") && result.partner && (
              <p role="status" className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900" data-testid="lease-forget-partner-other">{t("leaseDelete.partnerOtherDevice", { partner: result.partner.host_name })}</p>
            )}
            {result.mismatches.includes("partner_not_checked") && (
              <p role="status" className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900" data-testid="lease-forget-partner">
                {result.partner ? t("leaseDelete.partnerNotChecked", { partner: result.partner.host_name }) : t("leaseDelete.partnerUnknown")}
              </p>
            )}
            <div className="flex justify-end gap-2">
              {result.partner && result.mismatches.includes("partner_still_has") && (
                <Button type="button" variant="danger" onClick={() => setOnPartner(true)}>{t("leaseDelete.forgetOnPartner")}</Button>
              )}
              <Button type="button" onClick={onClose}>{t("common.close")}</Button>
            </div>
          </div>
        )}
      </div>
    </Modal>
  );
}
