"use client";

import { Plus, Trash2 } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { useApproval } from "@/components/ApprovalRequestDialog";
import { SecretActionDialog, SecretDone } from "@/components/accounts/SecretActionDialog";
import { ApiKeyReveal } from "@/components/accounts/SecretResults";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { useConfirm } from "@/components/ui/Confirm";
import { usePresentation } from "@/lib/usePresentation";
import { Select } from "@/components/ui/Field";
import { Loading } from "@/components/ui/Loading";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { useToast } from "@/components/ui/Toast";
import { InfoTip } from "@/components/ui/Tooltip";
import { api } from "@/lib/api";
import { FwAccount, FwApiKey, FwApiKeys } from "@/lib/fwAccounts";
import { useRequestSeq } from "@/lib/useRequestSeq";

/** `created` comes as Unix seconds (a number or digits) or a date text, depending on the firewall version. */
export function createdText(value: FwApiKey["created"], locale: string): string {
  if (value === null || value === "") return "—";
  const n = typeof value === "number" ? value : /^\d+$/.test(value) ? Number(value) : NaN;
  const date = Number.isNaN(n) ? new Date(value) : new Date(n * 1000);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString(locale);
}

/** The API keys of the account on one firewall: the LAST SIX characters of each key, created, description. A key's text is never shown (OPNexus does not have it).
 *  A NEW key and its secret are shown once, at the moment of creating it (B-2b). */
export function AccountApiKeysPanel({ account, onChanged }: { account: FwAccount; onChanged: () => void | Promise<void> }) {
  const { t, errorMessage, locale } = useLanguage();
  const confirmAction = useConfirm();
  const presenting = usePresentation();
  const approval = useApproval();
  const toast = useToast();
  const lacksDeploy = useMissingPermission("accounts.deploy");
  const hosts = account.deployments;
  const [hostId, setHostId] = useState(hosts[0]?.host_id ?? "");
  const [keys, setKeys] = useState<FwApiKeys | null>(null);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [reveal, setReveal] = useState<SecretDone | null>(null);
  const chosen = hosts.find((h) => h.host_id === hostId) ?? hosts[0];

  // `keepError`: read the list again after a refused action without wiping the refusal the person has to read.
  const begin = useRequestSeq();      // the keys of the firewall chosen before must not land under the one chosen now (RV15a M12)
  const load = useCallback(async (id: string, keepError = false) => {
    const current = begin();
    setLoading(true); if (!keepError) setError(null);
    try { const list = await api.fwAccountApiKeys(account.id, id); if (current()) setKeys(list); }
    catch (e) { if (current()) { setKeys(null); setError(errorMessage(e, "accounts.keys.loadFailed")); } }
    finally { if (current()) setLoading(false); }
  }, [account.id, errorMessage, begin]);
  const chosenId = chosen?.host_id;
  useEffect(() => { if (chosenId) load(chosenId); }, [chosenId, load]);

  async function revoke(key: FwApiKey) {
    if (presenting) { toast.show(t("errors.PRESENTATION_MODE"), "danger"); return; }   // refuse before the question, as the typed dialogs do
    if (!chosen || !(await confirmAction(t("accounts.keys.revokeConfirm", { hint: key.key_hint, name: account.username, host: chosen.host_name }), { danger: true }))) return;
    setBusy(true); setError(null);
    let refused = false;
    try {
      const out = await approval.guard(() => api.revokeFwAccountApiKey(account.id, chosen.host_id, key.ref));
      if (!out.pending) toast.show(t("accounts.keys.revoked", { hint: out.value.key_hint }), "success");
    } catch (e) { refused = true; setError(errorMessage(e, "accounts.keys.revokeFailed")); }     // read the list again below WITHOUT wiping this text
    finally { setBusy(false); await load(chosen.host_id, refused); await onChanged(); }
  }

  async function created(result: SecretDone) {
    setCreating(false);
    if (result.kind === "api_key") setReveal(result);
    if (chosen) await load(chosen.host_id);
    await onChanged();
  }

  if (hosts.length === 0) return <p className="text-sm text-slate-500">{t("accounts.keys.notDeployed")}</p>;
  return (
    <div className="space-y-3">
      <div className="max-w-xs">
        <label htmlFor="keys-host" className="mb-1 block text-sm font-medium text-slate-700">{t("accounts.keys.host")}</label>
        <Select id="keys-host" value={chosen?.host_id ?? ""} onChange={(e) => setHostId(e.target.value)}>
          {hosts.map((h) => <option key={h.host_id} value={h.host_id}>{h.host_name}</option>)}
        </Select>
      </div>
      <PermissionLock missing={lacksDeploy} text={t("accounts.lock.deploy")}>
        <Button variant="outline" disabled={!!lacksDeploy || busy || chosen?.status !== "success"} onClick={() => setCreating(true)}><Plus size={14} />{t("accounts.keys.create")}</Button>
      </PermissionLock>
      {chosen && chosen.status !== "success" && <p className="text-xs text-slate-500">{t("accounts.login.needsSettled")}</p>}
      {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
      {loading && <Loading>{t("accounts.fleet.reading")}</Loading>}
      {keys && !keys.readable && <p role="note" className="rounded-lg bg-flame-50 p-3 text-sm text-flame-800">{t("accounts.keys.unreadable")}</p>}
      {keys && keys.readable && keys.keys.length === 0 && <p className="text-sm text-slate-500">{t("accounts.keys.none")}</p>}
      {keys && keys.keys.length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 text-xs uppercase tracking-wide text-slate-500">
              <tr>
                <th className="px-3 py-2 font-medium">
                  {t("accounts.keys.hintColumn")}
                  <InfoTip text={t("accounts.keys.hint")} size={13} className="ml-1 align-middle normal-case" />
                </th>
                <th className="px-3 py-2 font-medium">{t("accounts.keys.created")}</th>
                <th className="px-3 py-2 font-medium">{t("accounts.keys.description")}</th>
                <th className="px-3 py-2"><span className="sr-only">{t("accounts.adopt.action")}</span></th>
              </tr>
            </thead>
            <tbody>
              {keys.keys.map((k) => (
                <tr key={k.ref} className="border-b border-slate-100 last:border-0">
                  <td className="px-3 py-2 font-mono text-xs">…{k.key_hint}{k.is_management && <Badge tone="info" className="ml-2">{t("accounts.keys.management")}</Badge>}</td>
                  <td className="px-3 py-2">{createdText(k.created, locale)}</td>
                  <td className="break-all px-3 py-2">{k.descr || "—"}</td>
                  <td className="px-3 py-2 text-right">
                    {k.is_management
                      ? <span className="text-xs text-slate-500">{t("accounts.keys.managementKept")}</span>
                      : (
                        <PermissionLock missing={lacksDeploy} text={t("accounts.lock.deploy")}>
                          <Button variant="dangerSubtle" disabled={!!lacksDeploy || busy} onClick={() => revoke(k)} aria-label={t("accounts.keys.revokeOne", { hint: k.key_hint })}><Trash2 size={14} />{t("accounts.keys.revoke")}</Button>
                        </PermissionLock>
                      )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {creating && chosen && <SecretActionDialog kind="api_key" account={account} hosts={[chosen]} hostId={chosen.host_id} onClose={() => setCreating(false)} onDone={created} />}
      {reveal?.kind === "api_key" && <ApiKeyReveal account={account.username} result={reveal.result} onClose={() => setReveal(null)} />}
    </div>
  );
}
