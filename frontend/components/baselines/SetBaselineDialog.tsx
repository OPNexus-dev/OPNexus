"use client";

import { useEffect, useState } from "react";
import { useWhen } from "@/components/baselines/BaselineBits";
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { Input, Label, Select } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { api, HostBackup } from "@/lib/api";
import { BaselineRecord } from "@/lib/baselines";

const NOTE_LIMIT = 300;

/**
 * "Set as new baseline" / "Choose another backup" (1.47, A-5). The backup defaults to the newest; a note is required while the firewall deviates (the decision
 * should say why). Setting a baseline changes OPNexus's own record only: nothing is written to the firewall.
 */
export function SetBaselineDialog({ hostId, hostName, current, deviating, deviatingAreas, choose, onClose, onDone }: {
  hostId: string; hostName: string; current: BaselineRecord | null; deviating: boolean; deviatingAreas: number; choose: boolean; onClose: () => void; onDone: () => void;
}) {
  const { t, errorMessage } = useLanguage();
  const when = useWhen();
  const [backups, setBackups] = useState<HostBackup[] | null>(null);
  const [snapshot, setSnapshot] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    api.listHostBackups(hostId)
      .then((list) => { if (active) setBackups(list); })
      .catch((e) => { if (active) setError(errorMessage(e, "baselines.set.backupsFailed")); });
    return () => { active = false; };
  }, [hostId, errorMessage]);

  const needNote = deviating && note.trim() === "";
  async function submit() {
    setBusy(true); setError(null);
    try {
      await api.setHostBaseline(hostId, { ...(snapshot ? { snapshot_id: snapshot } : {}), ...(note.trim() ? { note: note.trim() } : {}) });
      onDone();
    } catch (e) {
      setError(errorMessage(e, "baselines.set.failed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal title={t("baselines.set.title", { name: hostName })} onClose={onClose}>
      <div className="space-y-4">
        {choose && (
          <div>
            <Label htmlFor="baseline-backup">{t("baselines.set.backup")}</Label>
            <Select id="baseline-backup" value={snapshot} onChange={(e) => setSnapshot(e.target.value)} disabled={!backups}>
              <option value="">{t("baselines.set.newest", { time: backups?.[0] ? when(backups[0].created_at) : "" })}</option>
              {(backups ?? []).slice(1).map((b) => <option key={b.id} value={b.id}>{when(b.created_at)}</option>)}
            </Select>
          </div>
        )}
        <div>
          <Label htmlFor="baseline-note">{t("baselines.set.note")}</Label>
          <Input id="baseline-note" value={note} maxLength={NOTE_LIMIT} placeholder={t("baselines.set.notePlaceholder")} onChange={(e) => setNote(e.target.value)} aria-required={deviating} />
          {deviating && <p className="mt-1 text-xs text-slate-500">{t("baselines.set.noteRequired")}</p>}
        </div>
        <p className="text-sm text-slate-600">
          {current && t("baselines.set.replaces", { time: when(current.approved_at) })}
          {deviating && deviatingAreas > 0 && ` ${t("baselines.set.takesOver", { count: deviatingAreas })}`}
        </p>
        {error && <p role="alert" className="text-sm text-[rgb(var(--tone-danger-text))]">{error}</p>}
        <div className="flex flex-wrap justify-end gap-2">
          <Button variant="ghost" onClick={onClose}>{t("baselines.set.cancel")}</Button>
          <Button onClick={submit} loading={busy} disabled={busy || needNote || !backups}>{t("baselines.set.confirm")}</Button>
        </div>
      </div>
    </Modal>
  );
}
