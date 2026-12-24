"use client";

import { useEffect, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { RightsPicker } from "@/components/accounts/RightsPicker";
import { TargetPicker } from "@/components/accounts/TargetPicker";
import { Button } from "@/components/ui/Button";
import { ConflictNotice } from "@/components/ui/ConflictNotice";
import { FieldGroup, Input, Select } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { api, DeviceGroup, Host } from "@/lib/api";
import { useEditConflict } from "@/lib/editConflict";
import { FwAccount, FwAccountInput, FwGroup, NAME_PATTERN, parseKeyLines, SHELL_PATTERN, SSH_PRIVATE_KEY_REJECTED } from "@/lib/fwAccounts";

const SHELLS = ["/bin/csh", "/bin/sh", "/usr/local/sbin/opnsense-shell", "/usr/sbin/nologin"];

export const emptyAccount: FwAccountInput = {
  username: "", full_name: "", email: "", comment: "", disabled: false, expires: null, shell: "", privileges: [], admin_group: false, memberships_managed: true,
  ssh_keys_managed: true, ssh_keys: [], group_ids: [], ensure: "present", target_host_ids: [], target_group_ids: [],
};

/** The editable part of a stored account (the key lines are not part of the answer: they come from the newest revision, see below). */
function fromAccount(a: FwAccount): FwAccountInput {
  return {
    username: a.username, full_name: a.full_name, email: a.email, comment: a.comment, disabled: a.disabled, expires: a.expires, shell: a.shell, privileges: a.privileges,
    admin_group: a.admin_group, memberships_managed: a.memberships_managed, ssh_keys_managed: a.ssh_keys_managed, ssh_keys: [], group_ids: a.group_ids, ensure: a.ensure === "absent" ? "absent" : "present",
    target_host_ids: a.target_host_ids, target_group_ids: a.target_group_ids,
  };
}

/**
 * Create or edit the DRAFT of a central firewall account (nothing reaches a firewall before the rollout). There is no password field and no OTP field: a password
 * or a second factor is never typed, shown or sent here. SSH keys are PUBLIC keys; the server refuses a private key, does not keep it, and the box is emptied then.
 * On an edit the stored key lines are read from the newest revision (the account itself only carries their fingerprints); when that does not match, the box starts
 * empty and says so, because saving replaces the keys with what the box holds.
 */
export function AccountForm({ account, restored, hosts, deviceGroups, fwGroups, onClose, onSaved }: {
  account: FwAccount | null; restored?: FwAccountInput; hosts: Host[]; deviceGroups: DeviceGroup[]; fwGroups: FwGroup[]; onClose: () => void; onSaved: (saved: FwAccount) => void;
}) {
  const { t, errorMessage } = useLanguage();
  const [base, setBase] = useState<FwAccount | null>(account);
  const [form, setForm] = useState<FwAccountInput>(restored ? { ...emptyAccount, ...restored } : account ? fromAccount(account) : emptyAccount);
  const [keysText, setKeysText] = useState((restored?.ssh_keys ?? []).join("\n"));
  const [keysState, setKeysState] = useState<"ready" | "loading" | "unknown">(account && !restored ? "loading" : "ready");
  const [acceptKeyLoss, setAcceptKeyLoss] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { conflict, capture, clear } = useEditConflict();

  // The stored key lines: the newest revision holds the account as it was saved. Used only when the number of keys matches the fingerprints of the account.
  useEffect(() => {
    if (!account || restored) return;
    let active = true;
    api.fwAccountRevisions(account.id)
      .then((revisions) => {
        if (!active) return;
        const lines = revisions[0]?.snapshot.ssh_keys;
        if (Array.isArray(lines) && lines.length === account.ssh_keys.length) { setKeysText(lines.join("\n")); setKeysState("ready"); }
        else setKeysState("unknown");
      })
      .catch(() => { if (active) setKeysState("unknown"); });
    return () => { active = false; };
  }, [account, restored]);

  const set = <K extends keyof FwAccountInput>(key: K, value: FwAccountInput[K]) => setForm((f) => ({ ...f, [key]: value }));
  const renamed = !!base && base.deployments.length > 0;
  const nameInvalid = form.username !== "" && !NAME_PATTERN.test(form.username);
  const shellInvalid = form.shell !== "" && !SHELL_PATTERN.test(form.shell);
  const keysEmptiesStored = !!base && keysState === "unknown" && base.ssh_keys.length > 0 && keysText.trim() === "" && form.ssh_keys_managed && !acceptKeyLoss;

  async function save(e: React.FormEvent) {
    e.preventDefault();
    if (nameInvalid || shellInvalid || !form.username.trim()) return;
    setSaving(true); setError(null);
    try {
      const body: FwAccountInput = { ...form, username: form.username.trim(), ssh_keys: parseKeyLines(keysText), expires: form.expires || null };
      const saved = base ? await api.updateFwAccount(base.id, body, base.updated_at) : await api.createFwAccount(body);
      clear();
      onSaved(saved);
    } catch (err) {
      if ((err as { code?: string } | null)?.code === SSH_PRIVATE_KEY_REJECTED) setKeysText("");   // a private key must not stay on the screen
      if (!capture(err)) setError(errorMessage(err, "accounts.saveFailed"));
    } finally { setSaving(false); }
  }

  async function reload() {
    if (!base) return;
    const fresh = await api.getFwAccount(base.id);
    setBase(fresh); setForm(fromAccount(fresh)); setKeysText(""); setKeysState("unknown");
    clear();
  }

  const groupsToChoose = fwGroups.filter((g) => g.ensure !== "absent" || form.group_ids.includes(g.id));
  return (
    <Modal title={base ? t("accounts.form.editTitle") : t("accounts.form.newTitle")} onClose={onClose} wide>
      <form onSubmit={save} className="max-h-[70vh] space-y-4 overflow-y-auto pr-1">
        <FieldGroup label={t("accounts.form.username")} hint={t("accounts.form.usernameHint")}>
          <Input required maxLength={32} value={form.username} readOnly={renamed} onChange={(e) => set("username", e.target.value)} placeholder={t("accounts.form.usernamePlaceholder")} autoComplete="off" spellCheck={false} />
          {nameInvalid && <p role="alert" className="mt-1 text-xs text-red-600">{t("accounts.form.usernameInvalid")}</p>}
          {renamed && <p className="mt-1 text-xs text-slate-500">{t("accounts.form.renameLocked")}</p>}
        </FieldGroup>
        <div className="grid gap-4 sm:grid-cols-2">
          <FieldGroup label={t("accounts.form.fullName")}>
            <Input maxLength={255} value={form.full_name} onChange={(e) => set("full_name", e.target.value)} autoComplete="off" />
          </FieldGroup>
          <FieldGroup label={t("accounts.form.email")}>
            <Input type="email" maxLength={255} value={form.email} onChange={(e) => set("email", e.target.value)} autoComplete="off" />
          </FieldGroup>
        </div>
        <FieldGroup label={t("accounts.form.comment")}>
          <textarea className="min-h-[4rem] w-full rounded-lg border border-slate-300 px-3 py-2 text-sm shadow-sm" maxLength={1024} value={form.comment} onChange={(e) => set("comment", e.target.value)} aria-label={t("accounts.form.comment")} />
        </FieldGroup>
        <div className="grid gap-4 sm:grid-cols-2">
          <FieldGroup label={t("accounts.form.expires")} hint={t("accounts.form.expiresHint")}>
            <Input type="date" value={form.expires ?? ""} onChange={(e) => set("expires", e.target.value || null)} />
          </FieldGroup>
          <FieldGroup label={t("accounts.form.shell")} hint={t("accounts.form.shellHint")}>
            <Input list="accounts-shells" value={form.shell} onChange={(e) => set("shell", e.target.value)} placeholder="/bin/sh" spellCheck={false} />
            <datalist id="accounts-shells">{SHELLS.map((s) => <option key={s} value={s} />)}</datalist>
            {shellInvalid && <p role="alert" className="mt-1 text-xs text-red-600">{t("accounts.form.shellInvalid")}</p>}
          </FieldGroup>
        </div>
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={form.disabled} onChange={(e) => set("disabled", e.target.checked)} />{t("accounts.form.disabled")}</label>

        <RightsPicker hosts={hosts} value={form.privileges} onChange={(v) => set("privileges", v)} preferredHostIds={[...form.target_host_ids]} />
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={form.admin_group} onChange={(e) => set("admin_group", e.target.checked)} />{t("accounts.form.adminGroup")}</label>
        <p className="-mt-2 text-xs text-slate-500">{t("accounts.form.adminGroupHint")}</p>

        <FieldGroup label={t("accounts.form.groups")} hint={t("accounts.form.groupsHint")}>
          <div className="space-y-1.5 rounded-lg border border-slate-200 p-3">
            {groupsToChoose.length === 0 && <p className="text-sm text-slate-500">{t("accounts.form.noGroups")}</p>}
            {groupsToChoose.map((g) => (
              <label key={g.id} className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={form.group_ids.includes(g.id)} onChange={() => set("group_ids", form.group_ids.includes(g.id) ? form.group_ids.filter((x) => x !== g.id) : [...form.group_ids, g.id])} />
                <span className="break-all">{g.name}</span>
              </label>
            ))}
          </div>
          <label className="mt-2 flex items-center gap-2 text-sm"><input type="checkbox" checked={form.memberships_managed} onChange={(e) => set("memberships_managed", e.target.checked)} />{t("accounts.form.membershipsManaged")}</label>
        </FieldGroup>

        <FieldGroup label={t("accounts.form.sshKeys")} hint={t("accounts.form.sshKeysHint")}>
          <textarea
            className="min-h-[6rem] w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs shadow-sm"
            aria-label={t("accounts.form.sshKeys")} value={keysText} onChange={(e) => setKeysText(e.target.value)} spellCheck={false} autoComplete="off"
            placeholder={t("accounts.form.sshKeysPlaceholder")} disabled={keysState === "loading"}
          />
          <p className="mt-1 text-xs text-slate-500">{t("accounts.form.sshKeysPublicOnly")}</p>
          {keysState === "unknown" && !!base && base.ssh_keys.length > 0 && <p role="note" className="mt-1 rounded-lg bg-flame-50 p-2 text-xs text-flame-800">{t("accounts.form.sshKeysNotLoaded", { count: base.ssh_keys.length })}</p>}
          {keysState === "unknown" && !!base && base.ssh_keys.length > 0 && keysText.trim() === "" && form.ssh_keys_managed && (
            <label className="mt-2 flex items-start gap-2 text-sm"><input type="checkbox" className="mt-1" checked={acceptKeyLoss} onChange={(e) => setAcceptKeyLoss(e.target.checked)} />{t("accounts.form.keysReplaceAck", { count: base.ssh_keys.length })}</label>
          )}
          <label className="mt-2 flex items-center gap-2 text-sm"><input type="checkbox" checked={form.ssh_keys_managed} onChange={(e) => set("ssh_keys_managed", e.target.checked)} />{t("accounts.form.sshKeysManaged")}</label>
        </FieldGroup>

        <TargetPicker hosts={hosts} groups={deviceGroups} hostIds={form.target_host_ids} groupIds={form.target_group_ids} onChange={(next) => setForm((f) => ({ ...f, ...next }))} />

        {base && (
          <FieldGroup label={t("accounts.form.wanted")} hint={t("accounts.form.wantedHint")}>
            <Select value={form.ensure} onChange={(e) => set("ensure", e.target.value === "absent" ? "absent" : "present")}>
              <option value="present">{t("accounts.form.wantedPresent")}</option>
              <option value="absent">{t("accounts.form.wantedAbsent")}</option>
            </Select>
          </FieldGroup>
        )}

        {conflict && <ConflictNotice conflict={conflict} onReload={reload} />}
        {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
        <div className="flex justify-end gap-2 pt-2">
          <Button type="button" variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
          <Button type="submit" loading={saving} disabled={saving || keysState === "loading" || nameInvalid || shellInvalid || !form.username.trim() || keysEmptiesStored}>{saving ? t("common.saving") : t("rules.saveDraft")}</Button>
        </div>
      </form>
    </Modal>
  );
}
