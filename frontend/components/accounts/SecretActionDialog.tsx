"use client";

import { Copy, Eye, EyeOff, RefreshCw, TriangleAlert } from "lucide-react";
import { FormEvent, useState } from "react";
import { useApproval } from "@/components/ApprovalRequestDialog";
import { useRiskAck } from "@/components/accounts/useRiskAck";
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { Input, InputWithActions, Label } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { useToast } from "@/components/ui/Toast";
import { api } from "@/lib/api";
import { useFindingText } from "@/components/accounts/FindingText";
import { blocksOf, FwAccount, FwAccountDeployment } from "@/lib/fwAccounts";
import { usePresentation } from "@/lib/usePresentation";
import { FwApiKeyResult, FwHostResult, FwOtpResult, FwSecretAction, generatePassword, needsTicket } from "@/lib/fwSecrets";

export type SecretDone =
  | { kind: "password"; hosts: FwHostResult[] }
  | { kind: "otp"; result: FwOtpResult }
  | { kind: "api_key"; result: FwApiKeyResult };

/**
 * One dialog for the three actions that carry a secret: set a password, set up a second factor, create an API key. What is typed (the new password, the person's own
 * password) lives in this component's state only: closing the dialog (also by a result) drops it. Nothing goes to storage or the address bar. The fields are
 * `autocomplete="new-password"` / `off`, so the browser does not offer to remember them.
 * When the server asks for a ticket (four-eyes duty), the dialog offers to request it from here and stays open (the typed values stay in memory until it closes).
 */
export function SecretActionDialog({ kind, account, hosts, hostId, onClose, onDone, onSettled }: {
  kind: FwSecretAction; account: FwAccount;
  /** The firewalls the action may run on (the account is on them and their change is settled). */
  hosts: FwAccountDeployment[];
  /** Pre-selected firewall (the button that was pressed). */
  hostId: string;
  onClose: () => void;
  onDone: (done: SecretDone) => void;
  /** The password was set on only SOME firewalls (the dialog stays open with the per-firewall list): the badge "password set on" and the tickets have changed already. */
  onSettled?: () => void;
}) {
  const { t, errorMessage } = useLanguage();
  const presenting = usePresentation();
  const toast = useToast();
  const approval = useApproval();
  const risk = useRiskAck();
  const findingText = useFindingText();
  const [chosen, setChosen] = useState<string[]>([hostId]);
  const [password, setPassword] = useState("");
  const [repeat, setRepeat] = useState("");
  const [shown, setShown] = useState(false);
  const [issuer, setIssuer] = useState("OPNsense");
  const [own, setOwn] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [ticketFor, setTicketFor] = useState<FwSecretAction | null>(null);
  const [ticketNote, setTicketNote] = useState<string | null>(null);
  const [partial, setPartial] = useState<FwHostResult[] | null>(null);

  const single = kind === "api_key";
  const chosenHosts = single ? [hostId] : chosen;
  const mismatch = kind === "password" && repeat !== "" && password !== repeat;
  const ready = chosenHosts.length > 0 && (kind !== "password" || (password !== "" && password === repeat));
  const host = hosts.find((h) => h.host_id === hostId);

  async function copyPassword() {
    try { await navigator.clipboard.writeText(password); toast.show(t("accounts.secrets.copied", { label: t("accounts.secrets.password.new") }), "success", 2000); }
    catch { toast.show(t("accounts.secrets.copyFailed"), "danger"); }
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!ready || busy) return;
    setBusy(true); setError(null); setTicketNote(null);
    try {
      const ctx = { host: host?.host_name ?? "", name: account.username };
      if (kind === "password") {
        // A risk (the role of the HA sync could not be read) is named by the server's first refusal; the person ticks it and the call is made again, once.
        const ran = await risk.run((acknowledgedRisks) => api.setFwAccountPassword(account.id, { password, hostIds: chosenHosts, currentPassword: own, acknowledgedRisks }), ctx);
        if (!ran.ok) { setOwn(""); return; }
        const out = ran.value;
        setPassword(""); setRepeat(""); setOwn("");
        if (out.hosts.every((h) => h.status === "ok")) onDone({ kind, hosts: out.hosts }); else { setPartial(out.hosts); onSettled?.(); }
      } else if (kind === "otp") {
        const ran = await risk.run((acknowledgedRisks) => api.newFwAccountOtp(account.id, { hostIds: chosenHosts, currentPassword: own, issuer: issuer.trim() || undefined, acknowledgedRisks }), ctx);
        if (!ran.ok) { setOwn(""); return; }
        setOwn("");
        onDone({ kind, result: ran.value });
      } else {
        const out = await api.createFwAccountApiKey(account.id, hostId, own);
        setOwn("");
        onDone({ kind, result: out });
      }
    } catch (err) {
      setOwn("");
      setTicketFor(needsTicket(err));
      // A refusal of the check names its blocks: the person reads what stops the action (a certificate that is not checked, ...), not only "see the blocks".
      const blocks = blocksOf(err);
      setError(blocks.length > 0 ? `${errorMessage(err, "accounts.secrets.failed")} ${blocks.map((b) => findingText("blocks", b)).join(" ")}` : errorMessage(err, "accounts.secrets.failed"));
    } finally { setBusy(false); }
  }

  async function askTicket() {
    if (!ticketFor) return;
    setBusy(true); setError(null);
    try {
      const out = await approval.guard(() => api.requestFwSecretTicket(account.id, ticketFor, chosenHosts));
      if (out.pending) setTicketNote(t("accounts.secrets.ticketAsked"));
      else { setTicketNote(t("accounts.secrets.ticketGranted")); setTicketFor(null); }
    } catch (err) { setError(errorMessage(err, "accounts.secrets.failed")); }
    finally { setBusy(false); }
  }

  const title = t(`accounts.secrets.${kind}.title`, { name: account.username });
  if (presenting) {        // refuse before anything is typed: the server would refuse at submit, after the passwords were entered
    return (
      <Modal title={title} onClose={onClose}>
        <p className="mb-3 text-sm text-slate-700">{t("errors.PRESENTATION_MODE")}</p>
        <div className="mt-4 flex justify-end"><Button onClick={onClose}>{t("common.close")}</Button></div>
      </Modal>
    );
  }
  if (partial) {
    return (
      <Modal title={title} onClose={onClose}>
        <p className="mb-3 text-sm text-slate-700">{t("accounts.secrets.partial")}</p>
        <ul className="space-y-1 text-sm">
          {partial.map((h) => <li key={h.host_id}>{h.host_name}: {h.status === "ok" ? t("accounts.secrets.hostOk") : t(`accounts.secrets.hostFailed.${h.reason ?? "refused"}`)}</li>)}
        </ul>
        <div className="mt-4 flex justify-end"><Button onClick={onClose}>{t("common.close")}</Button></div>
      </Modal>
    );
  }

  return (
    <Modal title={title} onClose={onClose}>
      {risk.dialog}
      <form onSubmit={submit} className="space-y-4" autoComplete="off">
        <div role="note" className="flex gap-2 rounded-lg border border-[rgb(var(--tone-warning-border))] bg-[rgb(var(--tone-warning-bg))] p-3 text-sm text-[rgb(var(--tone-warning-text))]">
          <TriangleAlert size={18} className="mt-0.5 shrink-0" aria-hidden="true" />
          <p>{t(`accounts.secrets.${kind}.warning`, { name: account.username, host: host?.host_name ?? "" })}</p>
        </div>

        {!single && (
          <fieldset>
            <legend className="mb-1 text-sm font-medium text-slate-700">{t("accounts.secrets.hosts")}</legend>
            <ul className="space-y-1">
              {hosts.map((h) => (
                <li key={h.host_id}>
                  <label className="flex items-center gap-2 text-sm">
                    <input type="checkbox" checked={chosen.includes(h.host_id)} onChange={() => setChosen((c) => (c.includes(h.host_id) ? c.filter((x) => x !== h.host_id) : [...c, h.host_id]))} />
                    <span className="break-all">{h.host_name}</span>
                  </label>
                </li>
              ))}
            </ul>
          </fieldset>
        )}

        {kind === "password" && (
          <>
            <div>
              <Label htmlFor="secret-password">{t("accounts.secrets.password.new")}</Label>
              <InputWithActions
                input={
                  <Input id="secret-password" type={shown ? "text" : "password"} value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" spellCheck={false} autoCapitalize="off" required />
                }
                actions={
                  <>
                    <Button type="button" variant="outline" onClick={() => setShown((s) => !s)} aria-label={shown ? t("accounts.secrets.password.hide") : t("accounts.secrets.password.show")}>{shown ? <EyeOff size={14} /> : <Eye size={14} />}</Button>
                    <Button type="button" variant="outline" onClick={() => { const p = generatePassword(); setPassword(p); setRepeat(p); setShown(true); }}><RefreshCw size={14} />{t("accounts.secrets.password.generate")}</Button>
                    <Button type="button" variant="outline" disabled={!password} onClick={() => { void copyPassword(); }} aria-label={t("accounts.secrets.copyOne", { label: t("accounts.secrets.password.new") })}><Copy size={14} />{t("accounts.secrets.copy")}</Button>
                  </>
                }
              />
              <p className="mt-1 text-xs text-slate-500">{t("accounts.secrets.password.rules")}</p>
            </div>
            <div>
              <Label htmlFor="secret-repeat">{t("accounts.secrets.password.repeat")}</Label>
              <Input id="secret-repeat" type={shown ? "text" : "password"} value={repeat} onChange={(e) => setRepeat(e.target.value)} autoComplete="new-password" spellCheck={false} autoCapitalize="off" required aria-invalid={mismatch || undefined} />
              {mismatch && <p role="alert" className="mt-1 text-xs text-red-700">{t("accounts.secrets.password.mismatch")}</p>}
            </div>
          </>
        )}

        {kind === "otp" && (
          <div>
            <Label htmlFor="secret-issuer">{t("accounts.secrets.otp.issuer")}</Label>
            <Input id="secret-issuer" value={issuer} onChange={(e) => setIssuer(e.target.value)} maxLength={40} autoComplete="off" />
            <p className="mt-1 text-xs text-slate-500">{t("accounts.secrets.otp.issuerHint")}</p>
          </div>
        )}

        <div>
          <Label htmlFor="secret-own">{t("accounts.secrets.own")}</Label>
          <Input id="secret-own" type="password" value={own} onChange={(e) => setOwn(e.target.value)} autoComplete="current-password" />
          <p className="mt-1 text-xs text-slate-500">{t("accounts.secrets.ownHint")}</p>
        </div>

        {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
        {ticketFor && (
          <div role="note" className="space-y-2 rounded-lg border border-slate-200 p-3 text-sm text-slate-700">
            <p>{t("accounts.secrets.ticketNeeded")}</p>
            <Button type="button" variant="outline" onClick={askTicket} disabled={busy || chosenHosts.length === 0}>{t("accounts.secrets.ticketAsk")}</Button>
          </div>
        )}
        {ticketNote && <p role="status" className="rounded-lg bg-slate-100 p-3 text-sm text-slate-700">{ticketNote}</p>}

        <div className="flex justify-end gap-2">
          <Button type="button" variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
          <Button type="submit" variant="danger" loading={busy} disabled={!ready}>{t(`accounts.secrets.${kind}.go`)}</Button>
        </div>
      </form>
    </Modal>
  );
}
