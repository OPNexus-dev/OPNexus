"use client";

// "Check and start" for a plugin job draft that already exists (RV15b M14): the draft that "Undo" prepares for a finished job. Without it that draft had only "Delete" and
// nothing could start it. It shows the same preview and the same ticks as the wizard (FleetJobDialog) and starts the draft. The server decides again: a preview that is no
// longer current is shown again, never started unseen.
import { useApproval } from "@/components/ApprovalRequestDialog";
import { useLanguage } from "@/components/LanguageProvider";
import { PreviewNotes, PreviewTable } from "@/components/plugins/FleetJobDialog";
import { Button } from "@/components/ui/Button";
import { Loading } from "@/components/ui/Loading";
import { Modal } from "@/components/ui/Modal";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { useToast } from "@/components/ui/Toast";
import { api } from "@/lib/api";
import type { PluginJob, PluginJobPreview } from "@/lib/plugins";
import { useEffect, useRef, useState } from "react";

export function PluginJobStart({ job, onClose, onDone }: { job: PluginJob; onClose: () => void; onDone: (job: PluginJob | null) => void }) {
  const { t, errorMessage } = useLanguage();
  const approval = useApproval();
  const toast = useToast();
  const lacksExecute = useMissingPermission("maintenance.execute");
  const [preview, setPreview] = useState<PluginJobPreview | null>(null);
  const [confirmed, setConfirmed] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const errorText = useRef(errorMessage);
  errorText.current = errorMessage;

  useEffect(() => {
    let active = true;
    setLoading(true);
    api.getPluginJobPreview(job.id)
      .then((p) => { if (active) { setPreview(p); setConfirmed((c) => c.filter((code) => p.acknowledge.includes(code))); } })
      .catch((e) => { if (active) setError(errorText.current(e, "plugins.jobs.previewFailed")); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [job.id]);

  const allConfirmed = !!preview && preview.acknowledge.every((code) => confirmed.includes(code));
  const canStart = !!preview && preview.can_execute && allConfirmed && !busy && !lacksExecute;
  const requestsApproval = approval.requires(preview?.rows.map((r) => r.host_id), "plugins");

  async function start() {
    if (!preview) return;
    setBusy(true);
    setError(null);
    try {
      const saved = await api.getPluginJobPreview(job.id);
      if (saved.token !== preview.token || [...saved.acknowledge].sort().join(",") !== [...preview.acknowledge].sort().join(",")) {
        setPreview(saved);
        setConfirmed([]);
        setNotice(t("plugins.jobs.changed"));
        return;
      }
      const out = await approval.guard(() => api.startPluginJob(job.id, { preview_token: saved.token, acknowledged_risks: saved.acknowledge }));
      if (out.pending) {
        toast?.show(t("plugins.jobs.requested"), "success");
        onDone(null);
        return;
      }
      toast?.show(t("plugins.jobs.started"), "success");
      onDone(out.value);
    } catch (e) {
      setError(errorMessage(e, "plugins.jobs.startFailed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal title={t("plugins.jobs.startDraft.title", { plugin: job.plugin, action: t(`plugins.jobs.action.${job.action}`) })} onClose={() => { if (!busy) onClose(); }} wide>
      <div className="max-h-[70vh] space-y-4 overflow-y-auto pr-1" data-testid="plugin-job-start">
        {loading && <Loading className="py-4">{t("common.loading")}</Loading>}
        {busy && <p role="status" className="rounded-lg bg-sky-50 p-3 text-sm text-sky-800">{t("plugins.jobs.starting")}</p>}
        {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
        {notice && <p role="status" className="text-sm text-slate-600">{notice}</p>}
        {preview && (
          <>
            <PreviewTable preview={preview} />
            <PreviewNotes preview={preview} confirmed={confirmed} onToggle={(code, on) => setConfirmed((c) => (on ? [...c, code] : c.filter((x) => x !== code)))} />
            {!preview.can_execute && preview.blocks.length === 0 && <p className="text-sm text-slate-600">{t("plugins.jobs.nothingToDo")}</p>}
            <p className="text-xs text-slate-500">{t("plugins.jobs.noRestartNote")}</p>
            <div className="flex justify-end gap-2">
              <Button type="button" variant="ghost" disabled={busy} onClick={onClose}>{t("common.cancel")}</Button>
              <PermissionLock missing={lacksExecute} text={t("plugins.jobs.lockExecute")}>
                <Button type="button" onClick={() => void start()} disabled={!canStart} loading={busy} data-testid="plugin-job-start-go">{requestsApproval ? t("approvals.requestButton") : t("plugins.jobs.start")}</Button>
              </PermissionLock>
            </div>
          </>
        )}
      </div>
    </Modal>
  );
}
