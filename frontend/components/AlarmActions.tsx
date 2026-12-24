"use client";

import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Input, Select } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { useToast } from "@/components/ui/Toast";
import { useLanguage } from "@/components/LanguageProvider";
import { InfoTip } from "@/components/ui/Tooltip";
import { api, NotificationProblem } from "@/lib/api";
import { alarmMarks, canMute, DEFAULT_MUTE_HOURS, MUTE_HOURS, whenText } from "@/lib/alarms";
import { useCan } from "@/lib/usePermissions";
import { usePresentation } from "@/lib/usePresentation";
import { BellOff, CheckCheck } from "lucide-react";
import { useState } from "react";

/** "Acknowledged by X" and "Muted until …": what is marked on an alarm that is still in the list. */
export function AlarmMarks({ problem }: { problem: NotificationProblem }) {
  const { t, locale } = useLanguage();
  const marks = alarmMarks(problem);
  if (!marks.acknowledged && !marks.mutedUntil) return null;
  return (
    <span className="flex flex-wrap items-center gap-1" data-testid="alarm-marks">
      {marks.acknowledged && (
        <Badge tone="info" title={problem.ack_note ?? undefined}>
          <CheckCheck size={12} aria-hidden /> {t("alarms.acknowledgedBy", { name: problem.acknowledged_by ?? "?" })}
        </Badge>
      )}
      {marks.mutedUntil && (
        <Badge tone="neutral">
          <BellOff size={12} aria-hidden /> {t("alarms.mutedUntil", { time: whenText(marks.mutedUntil, locale) })}
        </Badge>
      )}
    </span>
  );
}

export function AckDialog({ problem, onClose, onDone }: { problem: NotificationProblem; onClose: () => void; onDone: () => void }) {
  const { t, errorMessage } = useLanguage();
  const toast = useToast();
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api.acknowledgeNotificationProblem(problem.id, note.trim());
      toast.show(t("alarms.ackDone"), "success");
      onDone();
      onClose();
    } catch (err) {
      setError(errorMessage(err, "alarms.ackFailed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal title={t("alarms.ackTitle")} onClose={onClose}>
      <form onSubmit={submit} className="space-y-3">
        <p className="text-sm text-slate-600">{t("alarms.ackIntro")}</p>
        <label className="block text-sm">
          <span className="mb-1 block font-medium text-slate-700">{t("alarms.note")}</span>
          <Input value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} placeholder={t("alarms.notePlaceholder")} />
        </label>
        {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
        <div className="flex justify-end gap-2 border-t border-slate-100 pt-3">
          <Button type="button" variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
          <Button type="submit" loading={busy} disabled={busy}>{t("alarms.ack")}</Button>
        </div>
      </form>
    </Modal>
  );
}

/** Mute the messages about one firewall for a limited time, for everything that may be muted or for one kind of alarm. */
export function MuteDialog({ hostId, hostName, problemType, onClose, onDone }: {
  hostId: string; hostName: string; problemType?: string; onClose: () => void; onDone: () => void;
}) {
  const { t, errorMessage } = useLanguage();
  const toast = useToast();
  const [hours, setHours] = useState<number>(DEFAULT_MUTE_HOURS);
  const [scope, setScope] = useState<"all" | "type">("all");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api.createNotificationMute({
        host_id: hostId, hours, problem_types: scope === "type" && problemType ? [problemType] : [], ...(reason.trim() ? { reason: reason.trim() } : {}),
      });
      toast.show(t("alarms.muteDone", { name: hostName }), "success");
      onDone();
      onClose();
    } catch (err) {
      setError(errorMessage(err, "alarms.muteFailed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal title={t("alarms.muteTitle", { name: hostName })} onClose={onClose}>
      <form onSubmit={submit} className="space-y-3">
        <p className="text-sm text-slate-600">
          {t("alarms.muteIntro")}
          <InfoTip text={t("alarms.neverMuted")} size={13} className="ml-1 align-middle" />
        </p>
        <label className="block text-sm">
          <span className="mb-1 block font-medium text-slate-700">{t("alarms.duration")}</span>
          <Select value={hours} onChange={(e) => setHours(Number(e.target.value))}>
            {MUTE_HOURS.map((h) => <option key={h} value={h}>{t(`alarms.hours.${h}`)}</option>)}
          </Select>
        </label>
        {problemType && (
          <label className="block text-sm">
            <span className="mb-1 block font-medium text-slate-700">{t("alarms.scope")}</span>
            <Select value={scope} onChange={(e) => setScope(e.target.value as "all" | "type")}>
              <option value="all">{t("alarms.scopeAll")}</option>
              <option value="type">{t("alarms.scopeType", { type: t(`alarms.type.${problemType}`) })}</option>
            </Select>
          </label>
        )}
        <label className="block text-sm">
          <span className="mb-1 block font-medium text-slate-700">{t("alarms.reason")}</span>
          <Input value={reason} maxLength={300} onChange={(e) => setReason(e.target.value)} placeholder={t("alarms.reasonPlaceholder")} />
        </label>
        {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
        <div className="flex justify-end gap-2 border-t border-slate-100 pt-3">
          <Button type="button" variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
          <Button type="submit" loading={busy} disabled={busy}>{t("alarms.mute")}</Button>
        </div>
      </form>
    </Modal>
  );
}

/** The two row actions of an alarm: acknowledge (or withdraw it) and mute the firewall. Only for accounts that may (`notifications.ack`). */
export function AlarmActions({ problem, onChanged }: { problem: NotificationProblem; onChanged: () => void }) {
  const { t, errorMessage } = useLanguage();
  const toast = useToast();
  const may = useCan("notifications.ack", true);
  const presenting = usePresentation();      // the buttons stay and say why they do nothing (the API answers 423 in this mode)
  const blocked = presenting ? t("presentation.blockedHint") : undefined;
  const [dialog, setDialog] = useState<"ack" | "mute" | null>(null);
  const [busy, setBusy] = useState(false);
  const acknowledged = Boolean(problem.acknowledged_at);
  const hostName = String(problem.context.host_name ?? "");

  async function withdraw() {
    setBusy(true);
    try {
      await api.withdrawNotificationAck(problem.id);
      onChanged();
    } catch (e) {
      toast.show(errorMessage(e, "alarms.ackFailed"), "danger");
    } finally {
      setBusy(false);
    }
  }

  const marked = alarmMarks(problem);
  if (!may && !marked.acknowledged && !marked.mutedUntil) return null;
  return (
    <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1">
      <AlarmMarks problem={problem} />
      {may && (acknowledged ? (
        <Button type="button" variant="ghost" className="!px-2 !py-1 text-xs" disabled={busy || presenting} title={blocked} onClick={withdraw}>{t("alarms.withdraw")}</Button>
      ) : (
        <Button type="button" variant="ghost" className="!px-2 !py-1 text-xs" disabled={presenting} title={blocked} onClick={() => setDialog("ack")}>{t("alarms.ack")}</Button>
      ))}
      {may && canMute(problem) && (
        <Button type="button" variant="ghost" className="!px-2 !py-1 text-xs" disabled={presenting} title={blocked} onClick={() => setDialog("mute")}>{t("alarms.muteAction")}</Button>
      )}
      {dialog === "ack" && <AckDialog problem={problem} onClose={() => setDialog(null)} onDone={onChanged} />}
      {dialog === "mute" && problem.host_id && (
        <MuteDialog hostId={problem.host_id} hostName={hostName} problemType={problem.problem_type} onClose={() => setDialog(null)} onDone={onChanged} />
      )}
    </div>
  );
}
