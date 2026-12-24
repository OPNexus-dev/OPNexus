"use client";

import { useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { RightsPicker } from "@/components/accounts/RightsPicker";
import { TargetPicker } from "@/components/accounts/TargetPicker";
import { Button } from "@/components/ui/Button";
import { ConflictNotice } from "@/components/ui/ConflictNotice";
import { FieldGroup, Input } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { api, DeviceGroup, Host } from "@/lib/api";
import { useEditConflict } from "@/lib/editConflict";
import { FwGroup, FwGroupInput, NAME_PATTERN, networksText, parseNetworks } from "@/lib/fwAccounts";

export const emptyGroup: FwGroupInput = { name: "", description: "", privileges: [], source_networks: [], target_host_ids: [], target_group_ids: [] };

function fromGroup(g: FwGroup): FwGroupInput {
  return { name: g.name, description: g.description, privileges: g.privileges, source_networks: g.source_networks, target_host_ids: g.target_host_ids, target_group_ids: g.target_group_ids };
}

/** Create or edit the DRAFT of a central firewall group (a set of rights, optionally limited to source networks). Members are chosen on the accounts. */
export function GroupForm({ group, restored, hosts, deviceGroups, onClose, onSaved }: {
  group: FwGroup | null; restored?: FwGroupInput; hosts: Host[]; deviceGroups: DeviceGroup[]; onClose: () => void; onSaved: (saved: FwGroup) => void;
}) {
  const { t, errorMessage } = useLanguage();
  const [base, setBase] = useState<FwGroup | null>(group);
  const [form, setForm] = useState<FwGroupInput>(restored ? { ...emptyGroup, ...restored } : group ? fromGroup(group) : emptyGroup);
  const [networks, setNetworks] = useState(networksText(form.source_networks));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { conflict, capture, clear } = useEditConflict();
  const set = <K extends keyof FwGroupInput>(key: K, value: FwGroupInput[K]) => setForm((f) => ({ ...f, [key]: value }));
  const nameInvalid = form.name !== "" && !NAME_PATTERN.test(form.name);
  const renamed = !!base && base.deployments.length > 0;

  async function save(e: React.FormEvent) {
    e.preventDefault();
    if (nameInvalid || !form.name.trim()) return;
    setSaving(true); setError(null);
    try {
      const body: FwGroupInput = { ...form, name: form.name.trim(), source_networks: parseNetworks(networks) };
      const saved = base ? await api.updateFwGroup(base.id, body, base.updated_at) : await api.createFwGroup(body);
      clear();
      onSaved(saved);
    } catch (err) {
      if (!capture(err)) setError(errorMessage(err, "accounts.saveFailed"));
    } finally { setSaving(false); }
  }

  async function reload() {
    if (!base) return;
    const fresh = (await api.listFwGroups()).find((g) => g.id === base.id);
    if (!fresh) throw new Error(t("editConflict.gone"));
    setBase(fresh); setForm(fromGroup(fresh)); setNetworks(networksText(fresh.source_networks));
    clear();
  }

  return (
    <Modal title={base ? t("accounts.groups.editTitle") : t("accounts.groups.newTitle")} onClose={onClose} wide>
      <form onSubmit={save} className="max-h-[70vh] space-y-4 overflow-y-auto pr-1">
        <FieldGroup label={t("accounts.groups.name")} hint={t("accounts.groups.nameHint")}>
          <Input required maxLength={32} value={form.name} readOnly={renamed} onChange={(e) => set("name", e.target.value)} autoComplete="off" spellCheck={false} />
          {nameInvalid && <p role="alert" className="mt-1 text-xs text-red-600">{t("accounts.form.usernameInvalid")}</p>}
          {renamed && <p className="mt-1 text-xs text-slate-500">{t("accounts.form.renameLocked")}</p>}
        </FieldGroup>
        <FieldGroup label={t("accounts.groups.description")}>
          <Input maxLength={255} value={form.description} onChange={(e) => set("description", e.target.value)} autoComplete="off" />
        </FieldGroup>
        <RightsPicker hosts={hosts} value={form.privileges} onChange={(v) => set("privileges", v)} preferredHostIds={[...form.target_host_ids]} />
        <FieldGroup label={t("accounts.groups.networks")} hint={t("accounts.groups.networksHint")}>
          <textarea className="min-h-[4rem] w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs shadow-sm" aria-label={t("accounts.groups.networks")}
            value={networks} onChange={(e) => setNetworks(e.target.value)} spellCheck={false} placeholder="192.0.2.0/24" />
        </FieldGroup>
        <TargetPicker hosts={hosts} groups={deviceGroups} hostIds={form.target_host_ids} groupIds={form.target_group_ids} onChange={(next) => setForm((f) => ({ ...f, ...next }))} />
        {conflict && <ConflictNotice conflict={conflict} onReload={reload} />}
        {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
        <div className="flex justify-end gap-2 pt-2">
          <Button type="button" variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
          <Button type="submit" loading={saving} disabled={saving || nameInvalid || !form.name.trim()}>{saving ? t("common.saving") : t("rules.saveDraft")}</Button>
        </div>
      </form>
    </Modal>
  );
}
