"use client";

import { KeyRound, Shuffle, ShieldOff, Smartphone } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { useApproval } from "@/components/ApprovalRequestDialog";
import { useLanguage } from "@/components/LanguageProvider";
import { SecretActionDialog, SecretDone } from "@/components/accounts/SecretActionDialog";
import { OtpReveal } from "@/components/accounts/SecretResults";
import { useRiskAck } from "@/components/accounts/useRiskAck";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { useConfirm } from "@/components/ui/Confirm";
import { usePresentation } from "@/lib/usePresentation";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { useToast } from "@/components/ui/Toast";
import { InfoTip } from "@/components/ui/Tooltip";
import { api } from "@/lib/api";
import { FwAccount, FwAccountDeployment, shortFingerprint } from "@/lib/fwAccounts";
import { FwSecretAction, FwSecretTicket } from "@/lib/fwSecrets";

/**
 * The sign-in of an account: the SSH keys as facts (type, fingerprint, comment; never the key line) and, per firewall, whether a password and a second factor exist.
 * OPNexus never reads a password or a seed back. It can set a password (typed once, sent once, never kept), set up a new second factor (the seed is shown ONCE),
 * give the account a random password nobody knows ("scramble") and remove the second factor (a lost device). All of it changes a firewall and cannot be undone, so it
 * needs `accounts.deploy`, the person's own password again and, where the four-eyes duty is on, a ticket an approver granted.
 */
export function AccountLoginPanel({ account, onChanged }: { account: FwAccount; onChanged: () => void | Promise<void> }) {
  const { t, errorMessage, locale } = useLanguage();
  const confirmAction = useConfirm();
  const presenting = usePresentation();
  const approval = useApproval();
  const toast = useToast();
  const risk = useRiskAck();
  const lacksDeploy = useMissingPermission("accounts.deploy");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [dialog, setDialog] = useState<{ kind: FwSecretAction; hostId: string } | null>(null);
  const [reveal, setReveal] = useState<SecretDone | null>(null);
  const [tickets, setTickets] = useState<FwSecretTicket[]>([]);
  const lock = t("accounts.lock.deploy");
  const when = (iso: string | null) => (iso ? new Date(iso).toLocaleString(locale) : null);

  const loadTickets = useCallback(async () => {
    try { setTickets(await api.fwSecretTickets(account.id)); } catch { setTickets([]); }
  }, [account.id]);
  useEffect(() => { void loadTickets(); }, [loadTickets]);

  function done(result: SecretDone) {
    setDialog(null);
    if (result.kind === "password") toast.show(t("accounts.secrets.password.done", { count: result.hosts.length }), "success");
    else setReveal(result);
    void loadTickets();
    void onChanged();
  }

  async function scramble(d: FwAccountDeployment) {
    if (presenting) { toast.show(t("errors.PRESENTATION_MODE"), "danger"); return; }   // refuse before the question, as the typed dialogs do
    if (!(await confirmAction(t("accounts.login.scrambleConfirm", { name: account.username, host: d.host_name }), { danger: true }))) return;
    setBusy(`${d.host_id}:password`); setError(null);
    try {
      const out = await approval.guard(() => risk.run((ack) => api.scrambleFwAccountPassword(account.id, [d.host_id], ack), { host: d.host_name, name: account.username }));
      if (!out.pending && out.value.ok) toast.show(t("accounts.login.scrambled", { host: d.host_name }), "success");
    } catch (e) { setError(errorMessage(e, "accounts.login.actionFailed")); }
    finally { setBusy(null); await onChanged(); }
  }

  async function removeOtp(d: FwAccountDeployment) {
    if (presenting) { toast.show(t("errors.PRESENTATION_MODE"), "danger"); return; }   // refuse before the question, as the typed dialogs do
    if (!(await confirmAction(t("accounts.login.otpConfirm", { name: account.username, host: d.host_name }), { danger: true }))) return;
    setBusy(`${d.host_id}:otp`); setError(null);
    try {
      const out = await approval.guard(() => api.removeFwAccountOtp(account.id, [d.host_id]));
      if (!out.pending) toast.show(t("accounts.login.otpRemoved", { host: d.host_name }), "success");
    } catch (e) { setError(errorMessage(e, "accounts.login.actionFailed")); }
    finally { setBusy(null); await onChanged(); }
  }

  return (
    <div className="space-y-6">
      {risk.dialog}
      {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}

      <section aria-labelledby="login-keys" className="space-y-2">
        <h3 id="login-keys" className="text-sm font-medium text-slate-700">{t("accounts.login.keysTitle")}</h3>
        {account.ssh_keys.length === 0 ? <p className="text-sm text-slate-500">{t("accounts.login.noKeys")}</p> : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 text-xs uppercase tracking-wide text-slate-500">
                <tr><th className="px-3 py-2 font-medium">{t("accounts.login.keyType")}</th><th className="px-3 py-2 font-medium">{t("accounts.login.keyFingerprint")}</th><th className="px-3 py-2 font-medium">{t("accounts.login.keyComment")}</th></tr>
              </thead>
              <tbody>
                {account.ssh_keys.map((k) => (
                  <tr key={k.fingerprint} className="border-b border-slate-100 last:border-0">
                    <td className="px-3 py-2">{k.type}</td>
                    <td className="break-all px-3 py-2 font-mono text-xs" title={k.fingerprint}>{shortFingerprint(k.fingerprint)}</td>
                    <td className="break-all px-3 py-2">{k.comment || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="text-xs text-slate-500">{account.ssh_keys_managed ? t("accounts.login.keysManaged") : t("accounts.login.keysNotManaged")}</p>
      </section>

      <section aria-labelledby="login-state" className="space-y-2">
        <h3 id="login-state" className="text-sm font-medium text-slate-700">
          {t("accounts.login.stateTitle")}
          <InfoTip text={t("accounts.login.noSecrets")} size={13} className="ml-1 align-middle" />
        </h3>
        {account.deployments.length === 0 && <p className="text-sm text-slate-500">{t("accounts.login.notDeployed")}</p>}
        <ul className="space-y-3">
          {account.deployments.map((d) => {
            const settled = d.status === "success";
            return (
              <li key={d.host_id} className="rounded-xl border border-slate-200 p-3 text-sm">
                <p className="font-medium break-all">{d.host_name}</p>
                <dl className="mt-2 grid gap-x-4 gap-y-1 sm:grid-cols-[max-content_1fr]">
                  <dt className="text-slate-500">{t("accounts.login.password")}</dt>
                  <dd>
                    <Badge tone={d.password_state === "set" ? "success" : d.password_state === "reset_required" ? "warning" : "neutral"}>{t(`accounts.login.passwordState.${d.password_state}`)}</Badge>
                    {d.password_set_at && <span className="ml-2 text-xs text-slate-500">{d.password_set_by ? t("accounts.login.setAtBy", { at: when(d.password_set_at) ?? "", by: d.password_set_by }) : when(d.password_set_at)}</span>}
                  </dd>
                  <dt className="text-slate-500">{t("accounts.login.otp")}</dt>
                  <dd><Badge tone={d.otp_state === "set" ? "success" : "neutral"}>{t(`accounts.login.otpState.${d.otp_state}`)}</Badge></dd>
                </dl>
                <div className="mt-3 flex flex-wrap gap-2">
                  <PermissionLock missing={lacksDeploy} text={lock}>
                    <Button variant="outline" disabled={!!lacksDeploy || !settled || busy !== null} onClick={() => setDialog({ kind: "password", hostId: d.host_id })}><KeyRound size={14} />{t("accounts.login.setPassword")}</Button>
                  </PermissionLock>
                  <PermissionLock missing={lacksDeploy} text={lock}>
                    <Button variant="outline" disabled={!!lacksDeploy || !settled || busy !== null} onClick={() => setDialog({ kind: "otp", hostId: d.host_id })}><Smartphone size={14} />{t("accounts.login.setOtp")}</Button>
                  </PermissionLock>
                  <PermissionLock missing={lacksDeploy} text={lock}>
                    <Button variant="outline" disabled={!!lacksDeploy || !settled || busy !== null} loading={busy === `${d.host_id}:password`} onClick={() => scramble(d)}><Shuffle size={14} />{t("accounts.login.scramble")}</Button>
                  </PermissionLock>
                  <PermissionLock missing={lacksDeploy} text={lock}>
                    <Button variant="outline" disabled={!!lacksDeploy || !settled || busy !== null} loading={busy === `${d.host_id}:otp`} onClick={() => removeOtp(d)}><ShieldOff size={14} />{t("accounts.login.removeOtp")}</Button>
                  </PermissionLock>
                </div>
                {!settled && <p className="mt-2 text-xs text-slate-500">{t("accounts.login.needsSettled")}</p>}
              </li>
            );
          })}
        </ul>
      </section>
      {tickets.length > 0 && (
        <section aria-labelledby="login-tickets" className="space-y-2">
          <h3 id="login-tickets" className="text-sm font-medium text-slate-700">{t("accounts.secrets.ticketsTitle")}</h3>
          <ul className="space-y-1 text-sm text-slate-700">
            {tickets.map((k) => (
              <li key={k.id}>{t("accounts.secrets.ticketLine", { action: t(`accounts.secrets.action.${k.action}`), hosts: k.host_ids.map((id) => account.deployments.find((d) => d.host_id === id)?.host_name ?? id).join(", "), until: when(k.expires_at) ?? "" })}</li>
            ))}
          </ul>
        </section>
      )}

      {dialog && (
        <SecretActionDialog
          kind={dialog.kind} account={account} hostId={dialog.hostId}
          hosts={account.deployments.filter((d) => d.status === "success")}
          onClose={() => setDialog(null)} onDone={done}
          onSettled={() => { void loadTickets(); void onChanged(); }}
        />
      )}
      {reveal?.kind === "otp" && <OtpReveal account={account.username} result={reveal.result} onClose={() => setReveal(null)} />}
    </div>
  );
}
