"use client";

import { useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { FieldGroup, Select } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import type { HostBackup } from "@/lib/api";

/**
 * Choose two stored backups of a firewall to compare (the list is newest first). The answer is always (older, newer): the order the two were picked in does not matter, and
 * the same backup twice is not offered. Opens the same diff as the "Changes" button of a row, which compares a backup with the one before it.
 */
export function BackupComparePicker({ backups, onCompare, onClose }: { backups: HostBackup[]; onCompare: (older: string, newer: string) => void; onClose: () => void }) {
  const { t, locale } = useLanguage();
  const [first, setFirst] = useState(backups[1]?.id ?? "");
  const [second, setSecond] = useState(backups[0]?.id ?? "");
  const stamp = (b: HostBackup) => new Date(b.created_at).toLocaleString(locale, { dateStyle: "medium", timeStyle: "medium" });
  const same = first === second;

  function go() {
    const a = backups.find((b) => b.id === first);
    const b = backups.find((x) => x.id === second);
    if (!a || !b || same) return;
    const [older, newer] = Date.parse(a.created_at) <= Date.parse(b.created_at) ? [a, b] : [b, a];
    onCompare(older.id, newer.id);
  }

  return (
    <Modal title={t("backupDiff.pickTitle")} onClose={onClose}>
      <div className="space-y-4">
        <p className="text-sm text-slate-600">{t("backupDiff.pickHint")}</p>
        <div className="grid gap-3 sm:grid-cols-2">
          <FieldGroup label={t("backupDiff.pickFirst")}>
            <Select value={first} onChange={(e) => setFirst(e.target.value)}>
              {backups.map((b) => <option key={b.id} value={b.id}>{stamp(b)}</option>)}
            </Select>
          </FieldGroup>
          <FieldGroup label={t("backupDiff.pickSecond")}>
            <Select value={second} onChange={(e) => setSecond(e.target.value)}>
              {backups.map((b) => <option key={b.id} value={b.id}>{stamp(b)}</option>)}
            </Select>
          </FieldGroup>
        </div>
        {same && <p role="alert" className="text-sm text-amber-800">{t("backupDiff.pickSame")}</p>}
        <div className="flex flex-wrap justify-end gap-2">
          <Button variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
          <Button onClick={go} disabled={same}>{t("backupDiff.pickGo")}</Button>
        </div>
      </div>
    </Modal>
  );
}
