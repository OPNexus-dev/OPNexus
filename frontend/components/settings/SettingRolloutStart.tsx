"use client";

// "Check and start" for a draft roll-out that already exists (1.47 UI acceptance U2 B3): the draft that "Take back" prepares for a finished roll-out, or a draft whose
// request was withdrawn. It shows the same preview and the same ticks as the wizard (what each firewall gets, the risks, the boot note) and starts the draft. The
// server decides again: a preview that is no longer current is shown again, never started unseen.
import { useApproval } from "@/components/ApprovalRequestDialog";
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { Loading } from "@/components/ui/Loading";
import { Modal } from "@/components/ui/Modal";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { useToast } from "@/components/ui/Toast";
import { Notes, PreviewTable, StartReason } from "@/components/settings/SettingRolloutDialog";
import { api } from "@/lib/api";
import type { Rollout, RolloutPreview } from "@/lib/settingRollout";
import { useEffect, useRef, useState } from "react";

export function SettingRolloutStart({ job, onClose, onDone }: { job: Rollout; onClose: () => void; onDone: (job: Rollout | null) => void }) {
  const { t, errorMessage } = useLanguage();
  const approval = useApproval();
  const toast = useToast();
  const lacksOperate = useMissingPermission("hosts.operate");
  const [preview, setPreview] = useState<RolloutPreview | null>(null);
  const [confirmed, setConfirmed] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const errorLine = useRef<HTMLParagraphElement>(null);
  useEffect(() => {
    if (error && typeof errorLine.current?.scrollIntoView === "function") errorLine.current.scrollIntoView({ block: "nearest" });
  }, [error]);
  const errorText = useRef(errorMessage);
  errorText.current = errorMessage;

  useEffect(() => {
    let active = true;
    setLoading(true);
    api.getRolloutPreview(job.id)
      .then((p) => { if (active) { setPreview(p); setConfirmed((c) => c.filter((code) => p.acknowledge.includes(code))); } })
      .catch((e) => { if (active) setError(errorText.current(e, "settingRollout.previewFailed")); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [job.id]);

  const allConfirmed = !!preview && preview.acknowledge.every((code) => confirmed.includes(code));
  const canStart = !!preview && preview.can_execute && allConfirmed && !busy && !lacksOperate;
  const requestsApproval = approval.requires(preview?.rows.map((r) => r.host_id), "system");

  async function start() {
    if (!preview) return;
    setBusy(true);
    setError(null);
    try {
      const saved = await api.getRolloutPreview(job.id);
      if (saved.token !== preview.token || [...saved.acknowledge].sort().join(",") !== [...preview.acknowledge].sort().join(",")) {
        setPreview(saved);
        setConfirmed([]);
        setNotice(t("settingRollout.changed"));
        return;
      }
      const out = await approval.guard(() => api.startRollout(job.id, { preview_token: saved.token, acknowledged_risks: saved.acknowledge }));
      if (out.pending) {
        toast?.show(t("settingRollout.requested"), "success");
        onDone(null);
        return;
      }
      toast?.show(t("settingRollout.started"), "success");
      onDone(out.value);
    } catch (e) {
      setError(errorMessage(e, "settingRollout.startFailed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal title={t("settingRollout.startDraft.title", { name: job.key.replaceAll("|", " ") })} onClose={() => { if (!busy) onClose(); }} wide>
      <div className="max-h-[70vh] space-y-4 overflow-y-auto pr-1" data-testid="setting-rollout-start">
        {loading && <Loading className="py-4">{t("common.loading")}</Loading>}
        {busy && <p role="status" className="rounded-lg bg-sky-50 p-3 text-sm text-sky-800" data-testid="setting-rollout-starting">{t("settingRollout.starting")}</p>}
        {error && !preview && <p role="alert" className="text-sm text-red-600">{error}</p>}
        {notice && <p role="status" className="text-sm text-slate-600">{notice}</p>}
        {preview && (
          <>
            <PreviewTable preview={preview} />
            <Notes preview={preview} confirmed={confirmed} onToggle={(code, on) => setConfirmed((c) => (on ? [...c, code] : c.filter((x) => x !== code)))} />
            {!preview.can_execute && preview.blocks.length === 0 && <p className="text-sm text-slate-600">{t("settingRollout.nothingToDo")}</p>}
            {preview.boot_tunable && <p className="text-sm text-amber-700" data-testid="setting-boot-note">{t("settingRollout.bootNote")}</p>}
            <p className="text-xs text-slate-500">{t("settingRollout.waveNote", { minutes: preview.options.confirm_minutes })}</p>
            <div className="sticky bottom-0 z-10 flex flex-wrap justify-end gap-2 border-t border-slate-100 bg-white pb-1 pt-3" data-testid="setting-rollout-footer">
              <Button type="button" variant="ghost" disabled={busy} onClick={onClose}>{t("common.cancel")}</Button>
              <PermissionLock missing={lacksOperate} text={t("settingRollout.lockOperate")}>
                <Button type="button" onClick={() => void start()} disabled={!canStart} loading={busy} data-testid="setting-rollout-start-go" aria-describedby="setting-start-reason">{requestsApproval ? t("approvals.requestButton") : t("settingRollout.start")}</Button>
              </PermissionLock>
              <StartReason preview={preview} confirmed={confirmed} id="setting-start-reason" />
              {error && <p ref={errorLine} role="alert" className="basis-full text-right text-sm text-red-600" data-testid="setting-rollout-error">{error}</p>}
            </div>
          </>
        )}
      </div>
    </Modal>
  );
}
