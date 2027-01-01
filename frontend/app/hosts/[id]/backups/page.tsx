"use client";

import { BackupComparePicker } from "@/components/BackupComparePicker";
import { BackupDiffModal } from "@/components/BackupDiffModal";
import { HostBaselineLink } from "@/components/baselines/HostBaselineLink";
import { useHost } from "@/components/host/HostShell";
import { useLanguage } from "@/components/LanguageProvider";
import { RestoreWizard } from "@/components/RestoreWizard";
import { Button } from "@/components/ui/Button";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { ScrollCard } from "@/components/ui/ScrollCard";
import { Skeleton } from "@/components/ui/Skeleton";
import { Spinner } from "@/components/ui/Spinner";
import { useToast } from "@/components/ui/Toast";
import { api, HostBackup, RestoreOperation } from "@/lib/api";
import { permissionLabel } from "@/lib/permissionLabel";
import { useCan } from "@/lib/usePermissions";
import { Download, GitCompare, RotateCcw } from "lucide-react";
import { useEffect, useState } from "react";

/** Firewall › Backups: the stored configurations, their differences, restores. */
export default function HostBackupsPage() {
  const { t, errorMessage, locale } = useLanguage();
  const { host } = useHost();
  const id = host.id;
  const toast = useToast();
  // The raw config.xml contains secrets: its download is admin-only on the server too.
  const readOnly = !useCan("hosts.manage");
  const lackPrepare = useMissingPermission("hosts.prepare");      // backing up and restoring prepare a change of the firewall: locked with the reason, not a 403 after the click
  const [comparing, setComparing] = useState(false);
  const [diffTarget, setDiffTarget] = useState<{ older: string; newer: string; chosen?: boolean } | null>(null);
  const [backups, setBackups] = useState<HostBackup[] | null>(null);
  const [backupsError, setBackupsError] = useState<string | null>(null);
  const [triggeringBackup, setTriggeringBackup] = useState(false);
  const [restoreTarget, setRestoreTarget] = useState<string | null>(null);
  const [restoreHistory, setRestoreHistory] = useState<RestoreOperation[] | null>(null);

  function loadRestoreHistory() {
    api.listRestoreOperations(id).then(setRestoreHistory).catch(() => {});
  }

  useEffect(() => {
    api
      .listHostBackups(id)
      .then(setBackups)
      .catch((e) => setBackupsError(errorMessage(e, "hostDetail.backupsFailed")));
    loadRestoreHistory();
  }, [id]); // eslint-disable-line react-hooks/exhaustive-deps

  async function handleTriggerBackup() {
    setTriggeringBackup(true);
    setBackupsError(null);
    try {
      const created = await api.triggerHostBackup(id);
      setBackups((prev) => [created, ...(prev ?? [])]);
      toast.show(t("hostDetail.backupDone"), "success");      // the new row is far below the button: say it worked (RV7)
    } catch (e) {
      setBackupsError(errorMessage(e, "hostDetail.backupFailed"));
    } finally {
      setTriggeringBackup(false);
    }
  }

  async function handleDownloadBackup(backupId: string) {
    try {
      const { blob, filename } = await api.downloadHostBackup(id, backupId);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (e) {
      setBackupsError(errorMessage(e, "hostDetail.downloadFailed"));
    }
  }

  function formatSize(bytes: number): string {
    return `${(bytes / 1024).toFixed(0)} KB`;
  }

  return (
    <div>
      <div className="mb-3 flex items-center justify-between">
        <h2 className="flex flex-wrap items-baseline gap-x-4 text-lg font-semibold text-slate-900">{t("hostDetail.backups")} <HostBaselineLink hostId={id} /></h2>
        <div className="flex flex-wrap items-center gap-2">
          {backups && backups.length > 1 && (
            <Button variant="outline" onClick={() => setComparing(true)}><GitCompare size={14} />{t("hostDetail.compare")}</Button>
          )}
          <PermissionLock missing={lackPrepare} text={t("hostDetail.lockBackup", { name: permissionLabel(t, "hosts.prepare") })}>
            <Button onClick={handleTriggerBackup} disabled={triggeringBackup || !!lackPrepare}>
              {triggeringBackup && <Spinner size={14} />}
              {t("hostDetail.backupNow")}
            </Button>
          </PermissionLock>
        </div>
      </div>
      <ScrollCard>
        {backupsError && <p className="px-5 py-4 text-sm text-red-600">{backupsError}</p>}
        {!backupsError && !backups && (
          <div className="space-y-3 p-5">
            <Skeleton className="h-4 w-full" />
            <Skeleton className="h-4 w-5/6" />
          </div>
        )}
        {backups && backups.length === 0 && (
          <p className="px-5 py-6 text-center text-slate-400">{t("hostDetail.noBackups")}</p>
        )}
        {backups && backups.length > 0 && (
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
              <tr>
                <th className="px-5 py-3 font-medium">{t("hostDetail.colTime")}</th>
                <th className="px-5 py-3 font-medium">{t("hostDetail.colSize")}</th>
                <th className="px-5 py-3 font-medium"><span className="sr-only">{t("common.actions")}</span></th>
              </tr>
            </thead>
            <tbody>
              {backups.map((backup, index) => (
                <tr key={backup.id} className="border-b border-slate-100 last:border-0">
                  <td className="px-3 py-3 text-slate-900 sm:px-5">{new Date(backup.created_at).toLocaleString(locale)}</td>
                  <td className="px-3 py-3 text-slate-500 sm:px-5">{formatSize(backup.size)}</td>
                  <td className="px-3 py-3 sm:px-5">
                    <div className="flex justify-end gap-x-1">
                    {index + 1 < backups.length && (
                      <Button variant="ghost" className="!px-2 sm:!px-3.5" title={t("hostDetail.changes")} aria-label={t("hostDetail.changes")} onClick={() => setDiffTarget({ older: backups[index + 1].id, newer: backup.id })}>
                        <GitCompare size={14} />
                        <span className="hidden sm:inline">{t("hostDetail.changes")}</span>
                      </Button>
                    )}
                    {!readOnly && (
                      <Button variant="ghost" className="!px-2 sm:!px-3.5" title={t("hostDetail.download")} aria-label={t("hostDetail.download")} onClick={() => handleDownloadBackup(backup.id)}>
                        <Download size={14} />
                        <span className="hidden sm:inline">{t("hostDetail.download")}</span>
                      </Button>
                    )}
                    <PermissionLock missing={lackPrepare} text={t("hostDetail.lockRestore", { name: permissionLabel(t, "hosts.prepare") })}>
                      <Button variant="ghost" className="!px-2 sm:!px-3.5" title={t("hostDetail.restore")} aria-label={t("hostDetail.restore")} disabled={!!lackPrepare} onClick={() => setRestoreTarget(backup.id)}>
                        <RotateCcw size={14} />
                        <span className="hidden sm:inline">{t("hostDetail.restore")}</span>
                      </Button>
                    </PermissionLock>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </ScrollCard>

      {restoreHistory && restoreHistory.length > 0 && (
        <>
          <h2 className="mb-3 mt-8 text-lg font-semibold text-slate-900">{t("hostDetail.restoreHistory")}</h2>
          <ScrollCard>
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
                <tr>
                  <th className="px-5 py-3 font-medium">{t("hostDetail.colTime")}</th>
                  <th className="px-5 py-3 font-medium">{t("hostDetail.colBackup")}</th>
                  <th className="px-5 py-3 font-medium">{t("hosts.status")}</th>
                </tr>
              </thead>
              <tbody>
                {restoreHistory.map((op) => (
                  <tr key={op.id} className="border-b border-slate-100 last:border-0">
                    <td className="px-5 py-3 text-slate-900">{new Date(op.created_at).toLocaleString(locale)}</td>
                    <td className="px-5 py-3 text-slate-500">{op.backup_id}</td>
                    <td className="px-5 py-3">
                      {op.status === "verified" && <span className="text-emerald-700">{t("hostDetail.restoreVerified")}</span>}
                      {op.status === "handed_off" && <span className="text-flame-700">{t("hostDetail.restoreHandedOff")}</span>}
                      {op.status === "cancelled" && <span className="text-slate-500">{t("hostDetail.restoreCancelled")}</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </ScrollCard>
        </>
      )}
      {comparing && backups && <BackupComparePicker backups={backups} onClose={() => setComparing(false)} onCompare={(older, newer) => { setComparing(false); setDiffTarget({ older, newer, chosen: true }); }} />}
      {diffTarget && <BackupDiffModal hostId={id} older={diffTarget.older} newer={diffTarget.newer} chosen={diffTarget.chosen} onClose={() => setDiffTarget(null)} />}
      {restoreTarget && (
        <RestoreWizard
          hostId={id}
          hostName={host.name}
          backupId={restoreTarget}
          onClose={() => setRestoreTarget(null)}
          onChanged={loadRestoreHistory}
        />
      )}
    </div>
  );
}
