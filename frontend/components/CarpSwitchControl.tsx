"use client";

import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Input, Select } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { Spinner } from "@/components/ui/Spinner";
import { InfoTip, Tooltip } from "@/components/ui/Tooltip";
import { api, CarpSwitchPreview, Host, HostOperation, MaintenanceState } from "@/lib/api";
import { useLanguage } from "@/components/LanguageProvider";
import { isUpstreamFailure, noticeText } from "@/lib/maintenanceNotices";
import type { TranslationParams } from "@/lib/i18n";
import { useReadOnly } from "@/lib/useReadOnly";
import { ArrowLeftRight, ArrowRight } from "lucide-react";
import { useState } from "react";

export function carpMaintenanceWarning(host: Host, state: MaintenanceState, t: (key: string, params?: TranslationParams) => string): string | null {
  if (!host.cluster_name || state.carp_maintenance_mode) return null;
  const peer = state.peers?.find((peer) => peer.id !== host.id && peer.carp_maintenance_mode);
  return peer ? t("carp.peerInMaintenance", { peer: peer.name }) : null;
}

const OPEN_STATUSES = ["starting", "submitted", "unknown"];

export function CarpSwitchControl({ host, state, disabled = false, disabledReason = null, operations = [], onChanged }: {
  host: Host;
  state: MaintenanceState;
  disabled?: boolean;
  /** Visible words for why `disabled` is set (a roll-out is running, ...). Nothing for a short busy state. */
  disabledReason?: string | null;
  /** The operations of this firewall: an open maintenance action blocks the switch, except the open handover that "Restore CARP normal operation" closes (S-D2). */
  operations?: HostOperation[];
  onChanged: () => unknown | Promise<unknown>;
}) {
  const readOnly = useReadOnly();
  const { t, ts, errorMessage, locale } = useLanguage();
  const [plan, setPlan] = useState<CarpSwitchPreview | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // One failed read (502) of the preview may be repeated; the run (carp-execute) never: it is a toggle and an unclear outcome must not be replayed.
  const [retryPreview, setRetryPreview] = useState(false);
  const [result, setResult] = useState<string | null>(null);
  // The result line is green for a switch that was confirmed and amber for one that is still open or found not effective (a warning, not a success).
  const [resultWarning, setResultWarning] = useState(false);
  // What the amber line is about: the operation that was left open and the role at that moment. The line is a statement about THAT operation, not a snapshot to keep (RV15a H3).
  const [resultOf, setResultOf] = useState<{ id: string | null; role: string | null | undefined } | null>(null);
  const [name, setName] = useState("");
  const [ack, setAck] = useState(false);
  const [autoRevertMinutes, setAutoRevertMinutes] = useState<number | "">(30);
  const maintenanceMode = Boolean(state.carp_maintenance_mode);
  const role = state.carp_status ?? host.carp_status;
  if (!host.cluster_name || (!maintenanceMode && role !== "MASTER")) return null;

  const enter = !maintenanceMode;
  const resultOperation = resultOf?.id ? operations.find((operation) => operation.id === resultOf.id) : undefined;
  // The warning is over when its operation was closed ("Confirm completion", the backend's own check, auto-revert) or the role changed since: the handover did take effect.
  const warningOver = resultWarning && !!resultOf && ((resultOperation !== undefined && !OPEN_STATUSES.includes(resultOperation.status)) || resultOf.role !== role);
  const showResult = result !== null && !warningOver;
  const openOperations = operations.filter((operation) => OPEN_STATUSES.includes(operation.status));
  // The way back is the way out of a handover that did not take effect: it must not wait for that very handover to be closed by hand (the backend supersedes it).
  const supersedesHandover = maintenanceMode && openOperations.some((operation) => operation.action === "carp_enter");
  const blockingOperations = openOperations.filter((operation) => !(maintenanceMode && operation.action === "carp_enter"));
  const blockedReason = disabledReason ?? (blockingOperations.length > 0 ? t("carp.blockedByOpenOperation") : null);
  const blocked = disabled || blockingOperations.length > 0;
  // Entering maintenance on a second node while one is already demoted
  // leaves both stuck (observed live twice) — steer to the right host
  // instead of letting this button open a preview that the backend would
  // reject anyway.
  const peerInMaintenance = enter ? state.peers?.find((peer) => peer.id !== host.id && peer.carp_maintenance_mode) : undefined;
  if (peerInMaintenance) return null;
  async function preview() {
    setBusy(true);setError(null);setRetryPreview(false);setResult(null);setResultWarning(false);setResultOf(null);
    try {
      setPlan(await api.previewCarpSwitch(host.id));setName("");setAck(false);
    } catch (caught) {
      setError(errorMessage(caught, "carp.previewFailed"));
      setRetryPreview(isUpstreamFailure(caught));
    } finally { setBusy(false); }
  }
  async function execute() {
    if (!plan) return;
    setBusy(true);setError(null);setRetryPreview(false);setResult(null);setResultWarning(false);setResultOf(null);
    try {
      const operation = await api.executeCarpSwitch(host.id,plan.preview_id,name,ack,plan.action==="carp_enter"?(autoRevertMinutes||null):null);
      // The backend closes the switch itself when it read the roles back (status "acknowledged"); otherwise it stays open for the confirmation.
      if (operation?.status === "acknowledged") setResult(plan.action === "carp_enter" ? t("carp.autoConfirmedEnter", { host: host.name }) : t("carp.autoConfirmedLeave"));
      else if (operation?.status === "submitted") {
        // The backend's own diagnosis (maintenance flag set but demotion 0: the partner will not take over) is shown as it is; the generic line only when there is none.
        setResult(operation.diagnosis && operation.message ? ts(operation.message) : t("carp.stillOpen"));     // the text is the server's German source text: through the server-text table, like the history
        setResultWarning(true);
        setResultOf({ id: operation.id ?? null, role });
      }
      setPlan(null);
      await onChanged();
    } catch (caught) {
      setError(errorMessage(caught, "carp.outcomeUnclear"));
      setPlan(null);
      await onChanged();
    } finally { setBusy(false); }
  }

  return <>
    <div>
      <Button variant={enter ? "danger" : "secondary"} disabled={readOnly || blocked || busy} aria-describedby={blocked && blockedReason ? "carp-blocked-reason" : undefined} onClick={() => void preview()}>
        {busy ? <Spinner size={13}/> : <ArrowLeftRight size={14}/>} {enter ? t("carp.switchToPartner") : t("carp.restoreNormal")}
      </Button>
      {blocked && blockedReason && <p id="carp-blocked-reason" className="mt-1 max-w-sm text-xs text-slate-600">{blockedReason}</p>}
      {error && <p role="alert" className="mt-1 max-w-sm text-xs text-red-600">{error}</p>}
      {error && retryPreview && (
        <p className="mt-1 flex max-w-sm flex-wrap items-center gap-2 text-xs text-slate-600">
          <Button variant="secondary" disabled={readOnly || busy} onClick={() => void preview()}>{t("maint.retry")}</Button>
          <InfoTip text={t("maint.retryHint")} size={13} />
        </p>
      )}
      {showResult && <p role={resultWarning ? "alert" : "status"} className={`mt-1 max-w-sm text-xs ${resultWarning ? "text-amber-800" : "text-emerald-700"}`}>{result}</p>}
    </div>
    {plan && <Modal title={plan.action === "carp_enter" ? t("carp.switchToPartner") : t("carp.restoreNormal")} onClose={() => { if (!busy) setPlan(null); }}>
      <div className="space-y-4 text-sm">
        <p className="flex items-center gap-2 font-medium text-flame-800">
          <ArrowLeftRight size={16} className="shrink-0" />
          {plan.action === "carp_enter" ? t("carp.handoverShort", { host: host.name }) : t("carp.leaveShort")}
          <InfoTip text={plan.action === "carp_enter" ? t("carp.enterDescription", { host: host.name }) : t("carp.leaveDescription", { host: host.name })} />
        </p>
        <div className="divide-y divide-slate-200 rounded-xl border border-slate-200">
          {plan.state.peers.map((peer) => {
            const current = peer.carp_status ?? peer.status;
            const expected = plan.action === "carp_enter" ? (peer.id === host.id ? "BACKUP" : "MASTER") : null;
            return (
              <p key={peer.id} className="flex items-center justify-between gap-3 px-3 py-2">
                <span className="truncate">{peer.name}</span>
                <span className="flex shrink-0 items-center gap-1.5 font-semibold">{current}{expected && <><ArrowRight size={14} className="text-slate-400" aria-label={t("carp.expectedRole")} />{expected}</>}</span>
              </p>
            );
          })}
        </div>
        {plan.action === "carp_leave" && supersedesHandover && <p role="note" className="rounded-lg bg-slate-50 px-3 py-2 text-xs text-slate-700">{t("carp.supersedesHandover")}</p>}
        {plan.action === "carp_enter" && plan.state.notices?.map((notice) => <p key={notice.code} className="flex items-start gap-1.5 rounded-lg bg-amber-50 px-3 py-2 text-xs text-amber-900">{noticeText(notice, t)}</p>)}
        <p className="flex items-center gap-1.5 text-xs text-slate-500">
          {t("carp.previewValidShort", { time: new Date(plan.expires_at).toLocaleTimeString(locale) })}
          <InfoTip text={t("carp.previewValidTip")} size={13} />
        </p>
        {plan.state.auto_revert_window && (
          <Badge tone="info">{t("carp.autoRevertRunning", { time: new Date(plan.state.auto_revert_window.auto_revert_at).toLocaleString(locale) })}</Badge>
        )}
        {plan.action === "carp_enter" && (
          <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
            <span className="flex min-w-0 items-center gap-1">{t("carp.autoRevertAfter")}<InfoTip text={t("carp.autoRevertHint")} size={13} /></span>
            <Select className="!w-auto max-w-full" aria-label={t("carp.autoRevertAfter")} value={String(autoRevertMinutes)} onChange={(event) => setAutoRevertMinutes(event.target.value === "" ? "" : Number(event.target.value))}>
              <option value="15">{t("carp.minutes", { n: 15 })}</option>
              <option value="30">{t("carp.minutes", { n: 30 })}</option>
              <option value="60">{t("carp.minutes", { n: 60 })}</option>
              <option value="">{t("carp.never")}</option>
            </Select>
          </div>
        )}
        <label className="block"><span className="flex items-center gap-1">{t("carp.confirmHostname")}<InfoTip text={t("updates.tipConfirmName")} size={13} /></span><Input className="mt-1" autoFocus autoComplete="off" spellCheck={false} aria-label={t("carp.confirmHostnameAria")} value={name} onChange={(event) => setName(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter" && !busy && name === host.name && ack) void execute(); }} placeholder={host.name}/></label>
        <label className="flex items-start gap-2"><input className="mt-0.5" type="checkbox" checked={ack} onChange={(event) => setAck(event.target.checked)}/><span className="flex items-start gap-1">{plan.action === "carp_enter" ? t("carp.ackEnterShort") : t("carp.ackLeaveShort")}<InfoTip text={`${plan.action === "carp_enter" ? t("carp.ackEnter") : t("carp.ackLeave")}${t("carp.ackCommon")}`} size={13} className="mt-0.5" /></span></label>
        {error && <p role="alert" className="text-red-600">{error}</p>}
        <Tooltip focusable={busy || name !== host.name || !ack} content={name !== host.name ? t("updates.confirmRunDisabledName") : !ack ? t("updates.confirmRunDisabledAck") : null}>
          <Button variant="danger" disabled={busy || name !== host.name || !ack} onClick={() => void execute()}>{busy ? <Spinner size={14}/> : <ArrowLeftRight size={14}/>} {plan.action === "carp_enter" ? t("carp.executeEnter") : t("carp.executeLeave")}</Button>
        </Tooltip>
      </div>
    </Modal>}
  </>;
}
