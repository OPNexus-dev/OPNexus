"use client";

// Roll one setting of the fleet matrix (a tunable or a log target) out to many firewalls, or remove it everywhere (1.47, A-13). Three steps: the value (from a
// firewall that has it, or typed in), the firewalls and the waves, the preview of what each firewall gets with its risks. The draft is made only when the person
// starts; a preview writes nothing. The server decides every call again; this dialog shows what it said.
import { useApproval } from "@/components/ApprovalRequestDialog";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { FieldGroup, Input, Select } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { useToast } from "@/components/ui/Toast";
import { InfoTip } from "@/components/ui/Tooltip";
import { api } from "@/lib/api";
import type { FleetHost } from "@/lib/fleetSettings";
import { groupFindings, groupLabel } from "@/lib/findings";
import { riskParams } from "@/lib/networkPreview";
import { Rollout, RolloutPreview, RolloutRisk, RolloutSpec, SettingKind, startBlock, valueOf, backupIsRecent, COPY_SOURCE_MAX_AGE_HOURS } from "@/lib/settingRollout";
import { AlertTriangle } from "lucide-react";
import { useEffect, useRef, useState } from "react";

type Step = "value" | "targets" | "review";
type T = (key: string, params?: Record<string, string | number>) => string;

/** The text of a block, risk or warning of a roll-out: the same texts as the single change, plus the codes of the roll-out itself. */
export function rolloutRiskText(t: T, section: "blocks" | "risks" | "warnings", item: RolloutRisk): string {
  const params = riskParams(t as never, item as never);
  const what = params.what;
  if (typeof what === "string") {
    const key = `settingRollout.what.${what}`;
    const text = t(key);
    params.what = text === key ? what : text;
  }
  return t(`network.${section}.${item.code}`, { host: item.host ?? "", ...params });
}

export interface SettingRolloutDialogProps {
  kind: SettingKind;
  /** the key the server knows the setting by: the tunable's name, or transport|host|port of a log target */
  settingKey: string;
  /** what the matrix calls the row */
  label: string;
  mode: "apply" | "remove";
  hosts: (Pick<FleetHost, "id" | "name" | "cluster"> & { backup?: FleetHost["backup"] })[];
  /** firewalls that have the entry (the choices for "copy from") */
  holders: string[];
  /** the firewall the matrix compares against, if any: the first choice for "copy from" */
  referenceId: string | null;
  onClose: () => void;
  /** the roll-out was started (the job) or a request for its approval was sent (null) */
  onDone: (job: Rollout | null) => void;
}

export function SettingRolloutDialog({ kind, settingKey, label, mode, hosts, holders, referenceId, onClose, onDone }: SettingRolloutDialogProps) {
  const { t, errorMessage } = useLanguage();
  const approval = useApproval();
  const toast = useToast();
  const lacksOperate = useMissingPermission("hosts.operate");
  // firewalls the server said do not have the setting after all (the matrix reads the last backup, the check reads the firewall): not offered again (RV6, V-V1 U1)
  const [lacking, setLacking] = useState<string[]>([]);
  const copyable = hosts.filter((h) => holders.includes(h.id) && !lacking.includes(h.id));
  // the list comes from stored backups, the check reads the firewall: one whose newest backup is old is shown, but cannot be chosen (RV7 B5)
  const [now] = useState(() => Date.now());
  const outdated = copyable.filter((h) => !backupIsRecent(h.backup, now));
  const usable = copyable.filter((h) => !outdated.includes(h));
  const [step, setStep] = useState<Step>(mode === "remove" ? "targets" : "value");
  const [source, setSource] = useState<"reference" | "typed">(usable.length > 0 ? "reference" : "typed");
  // the firewall to copy from is chosen on purpose (U-T2 F7): the one the matrix compares against, or the only one that has the setting; with several nothing is preselected
  const [reference, setReference] = useState(usable.find((h) => h.id === referenceId)?.id ?? (usable.length === 1 ? usable[0].id : ""));
  const [value, setValue] = useState("");
  const [descr, setDescr] = useState("");
  // nothing is ticked at the start: a roll-out writes to every ticked firewall, so each one is a decision (the buttons below choose many at once, on request)
  const [chosen, setChosen] = useState<string[]>([]);
  const [canary, setCanary] = useState("");
  const [waveSize, setWaveSize] = useState("");
  const [minutes, setMinutes] = useState("10");
  const [preview, setPreview] = useState<RolloutPreview | null>(null);
  const [confirmed, setConfirmed] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const logTarget = kind === "syslog_destination";
  const [transport, hostname, port] = logTarget ? settingKey.split("|") : ["", "", ""];

  function desired(): Record<string, string> | undefined {
    if (mode === "remove" || source === "reference") return undefined;
    if (!logTarget) return { tunable: settingKey, value: value.trim(), ...(descr.trim() ? { descr: descr.trim() } : {}) };
    return { transport, hostname, port: port === "514" ? "" : port, enabled: "1", description: descr.trim() };
  }

  function spec(): RolloutSpec {
    const size = Number.parseInt(waveSize, 10);
    const wait = Number.parseInt(minutes, 10);
    return {
      kind, key: settingKey, mode, desired: desired(), reference_host_id: mode === "apply" && source === "reference" ? reference : null, host_ids: chosen,
      options: { canary_host_id: canary && chosen.includes(canary) ? canary : null, wave_size: Number.isFinite(size) && size > 0 ? size : null, confirm_minutes: Number.isFinite(wait) && wait > 0 ? wait : null },
    };
  }

  async function toPreview() {
    setBusy(true);
    setError(null);
    try {
      const next = await api.previewRollout(spec());
      setPreview(next);
      setConfirmed((c) => c.filter((code) => next.acknowledge.includes(code)));
      setStep("review");
    } catch (e) {
      const err = e as { code?: string; params?: Record<string, unknown> } | null;
      if (err?.code === "SETTING_REFERENCE_MISSING") {
        const gone = hosts.find((h) => h.name === err.params?.host || h.id === reference);
        if (gone) setLacking((l) => (l.includes(gone.id) ? l : [...l, gone.id]));
        if (usable.every((h) => h.id === gone?.id)) setSource("typed");
        setReference("");
        setStep("value");                                       // back to the choice, where the firewall is no longer offered
      }
      setError(rolloutErrorText(e, "settingRollout.previewFailed"));
    } finally {
      setBusy(false);
    }
  }

  const allConfirmed = !!preview && preview.acknowledge.every((code) => confirmed.includes(code));
  const canStart = !!preview && preview.can_execute && allConfirmed && !busy && !lacksOperate;
  const requestsApproval = approval.requires(chosen, "system");
  const valueMissing = mode === "apply" && source === "typed" && !logTarget && value.trim() === "";
  const referenceMissing = mode === "apply" && source === "reference" && !reference;

  async function start() {
    if (!preview) return;
    setBusy(true);
    setError(null);
    let draftId: string | null = null;
    try {
      const draft = await api.createRollout(spec());
      draftId = draft.id;
      // the saved draft is what the server runs: its own preview decides. A different one is shown again, never started unseen.
      const saved = await api.getRolloutPreview(draft.id);
      if (saved.token !== preview.token || [...saved.acknowledge].sort().join(",") !== [...preview.acknowledge].sort().join(",")) {
        setPreview(saved);
        setConfirmed([]);
        setNotice(t("settingRollout.changed"));
        await api.deleteRollout(draft.id).catch(() => undefined);
        return;
      }
      const out = await approval.guard(() => api.startRollout(draft.id, { preview_token: saved.token, acknowledged_risks: saved.acknowledge }));
      if (out.pending) {
        draftId = null;                                     // the request refers to the draft: it stays
        toast?.show(t("settingRollout.requested"), "success");
        onDone(null);
        return;
      }
      draftId = null;
      toast?.show(t("settingRollout.started"), "success");
      onDone(out.value);
    } catch (e) {
      setError(rolloutErrorText(e));
      if (draftId) await api.deleteRollout(draftId).catch(() => undefined);
    } finally {
      setBusy(false);
    }
  }

  /** Any refusal of the server as one readable line next to the buttons: a field that is not valid is named in words, not by its field name. */
  function rolloutErrorText(e: unknown, fallback = "settingRollout.startFailed"): string {
    const err = e as { code?: string; params?: Record<string, unknown> } | null;
    if (err?.code === "SETTING_ROLLOUT_INVALID" && typeof err.params?.field === "string") {
      const field = err.params.field;
      const label = ["canary_host_id", "wave_size", "confirm_minutes", "host_ids"].includes(field) ? t(`settingRollout.invalidFields.${field}`) : field;
      return t("settingRollout.invalid", { field: label });
    }
    // another roll-out wrote the same firewalls between the check and the start: say what happened, not the generic "change not possible (nothing to change)"
    if (err?.code === "NETWORK_CHANGE_BLOCKED" && err.params?.reasons === "nothing_to_change") return t("settingRollout.nothingLeft");
    return errorMessage(e, fallback);
  }
  const nameOf = (id: string) => hosts.find((h) => h.id === id)?.name ?? id;
  // S2-B1: the chosen test firewall can be "already as wanted" and left out of the plan: the server then takes the next valid one. Say so, and name the pair only when the test firewall really is in one.
  const effectiveCanary = preview?.options.canary_host_id ?? null;
  const canaryLeftOut = !!preview && !!canary && !preview.rows.some((r) => r.host_id === canary);
  const canaryInPair = !!effectiveCanary && !!hosts.find((h) => h.id === effectiveCanary)?.cluster;
  // the refusal sits in the footer that stays at the bottom of the scrolled dialog, and is scrolled into view anyway (U-T2 F3: it was below the fold)
  const errorLine = useRef<HTMLParagraphElement>(null);
  useEffect(() => {
    if (error && typeof errorLine.current?.scrollIntoView === "function") errorLine.current.scrollIntoView({ block: "nearest" });
  }, [error]);
  const startError = error && <p ref={errorLine} role="alert" className="basis-full text-right text-sm text-red-600" data-testid="setting-rollout-error">{error}</p>;
  return (
    <Modal title={t(mode === "remove" ? "settingRollout.title.remove" : "settingRollout.title.apply", { name: label })} onClose={() => { if (!busy) onClose(); }} wide>
      <div className="max-h-[70vh] space-y-4 overflow-y-auto pr-1" data-testid="setting-rollout-dialog">
        {busy && step === "review" && <p role="status" className="rounded-lg bg-sky-50 p-3 text-sm text-sky-800" data-testid="setting-rollout-starting">{t("settingRollout.starting")}</p>}
        <ol className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-500" aria-label={t("settingRollout.steps.label")}>
          {(mode === "remove" ? ["targets", "review"] : ["value", "targets", "review"]).map((s, i) => (
            <li key={s} aria-current={s === step ? "step" : undefined} className={s === step ? "font-semibold text-slate-900" : undefined}>{i + 1}. {t(`settingRollout.steps.${s}`)}</li>
          ))}
        </ol>
        {notice && <p role="status" className="text-sm text-slate-600">{notice}</p>}

        {step === "value" && (
          <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); setStep("targets"); }}>
            <fieldset className="space-y-2">
              <legend className="mb-1 text-sm font-medium text-slate-700">{t("settingRollout.source.label")}</legend>
              <label className="flex items-center gap-2 text-sm">
                <input type="radio" name="source" checked={source === "reference"} disabled={usable.length === 0} onChange={() => setSource("reference")} data-testid="setting-source-reference" />
                {t("settingRollout.source.reference")}
              </label>
              {source === "reference" && copyable.length > 0 && (
                <FieldGroup label={t("settingRollout.source.from")}>
                  <Select value={reference} onChange={(e) => setReference(e.target.value)} data-testid="setting-source-from">
                    {!reference && <option value="">{t("settingRollout.source.choose")}</option>}
                    {copyable.map((h) => <option key={h.id} value={h.id} disabled={outdated.includes(h)}>{outdated.includes(h) ? t("settingRollout.source.outdatedOption", { name: h.name }) : h.name}</option>)}
                  </Select>
                </FieldGroup>
              )}
              {outdated.length > 0 && <p className="text-xs text-slate-600" data-testid="setting-source-outdated">{t("settingRollout.source.outdated", { names: outdated.map((h) => h.name).join(", "), hours: COPY_SOURCE_MAX_AGE_HOURS })}</p>}
              <label className="flex items-center gap-2 text-sm">
                <input type="radio" name="source" checked={source === "typed"} onChange={() => setSource("typed")} data-testid="setting-source-typed" />
                {t("settingRollout.source.typed")}
              </label>
            </fieldset>
            {source === "typed" && (
              <div className="space-y-3">
                {!logTarget && (
                  <FieldGroup label={t("settingRollout.value")}>
                    <Input value={value} onChange={(e) => setValue(e.target.value)} data-testid="setting-value" />
                  </FieldGroup>
                )}
                {logTarget && <p className="text-sm text-slate-600">{t("settingRollout.targetFixed", { transport, hostname, port: port || "514" })}</p>}
                <FieldGroup label={t("settingRollout.description")}>
                  <Input value={descr} onChange={(e) => setDescr(e.target.value)} />
                </FieldGroup>
              </div>
            )}
            <div className="sticky bottom-0 z-10 flex flex-wrap justify-end gap-2 border-t border-slate-100 bg-white pb-1 pt-3" data-testid="setting-rollout-footer">
              <Button type="button" variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
              <Button type="submit" disabled={valueMissing || referenceMissing}>{t("settingRollout.next")}</Button>
              {startError}
            </div>
          </form>
        )}

        {step === "targets" && (
          <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); void toPreview(); }}>
            {mode === "remove" && <p className="text-sm text-slate-600">{t(logTarget ? "settingRollout.removeNoteTarget" : "settingRollout.removeNoteTunable")}</p>}
            <fieldset className="space-y-1">
              <legend className="mb-1 text-sm font-medium text-slate-700">{t("settingRollout.targets")}</legend>
              <div className="mb-1 flex flex-wrap gap-2" data-testid="setting-host-choose">
                <Button type="button" variant="ghost" onClick={() => setChosen(hosts.map((h) => h.id))}>{t("settingRollout.selectAll", { count: hosts.length })}</Button>
                {holders.length > 0 && <Button type="button" variant="ghost" onClick={() => setChosen(hosts.filter((h) => holders.includes(h.id)).map((h) => h.id))}>{t("settingRollout.selectHolders", { count: holders.length })}</Button>}
                {chosen.length > 0 && <Button type="button" variant="ghost" onClick={() => setChosen([])}>{t("settingRollout.selectNone")}</Button>}
              </div>
              {hosts.map((h) => (
                <label key={h.id} className="flex items-center gap-2 text-sm">
                  <input type="checkbox" checked={chosen.includes(h.id)} onChange={(e) => setChosen((c) => (e.target.checked ? [...c, h.id] : c.filter((x) => x !== h.id)))} data-testid={`setting-host-${h.id}`} />
                  <span>{h.name}</span>
                  {h.cluster && <span className="text-xs text-slate-500">{h.cluster}</span>}
                </label>
              ))}
              <p className="text-xs text-slate-500">{t("settingRollout.targetsNote")}</p>
            </fieldset>
            <div className="space-y-3 rounded-lg border border-slate-200 p-3 text-sm">
              <FieldGroup label={t("settingRollout.canary")} hint={t("settingRollout.canaryInfo")}>
                <Select value={canary} onChange={(e) => setCanary(e.target.value)}>
                  <option value="">{t("settingRollout.canaryAuto")}</option>
                  {chosen.map((id) => <option key={id} value={id}>{nameOf(id)}</option>)}
                </Select>
              </FieldGroup>
              <FieldGroup label={t("settingRollout.waveSize")} hint={t("settingRollout.waveSizeInfo")}>
                <Input type="number" min={1} max={100} value={waveSize} onChange={(e) => setWaveSize(e.target.value)} placeholder={t("settingRollout.waveSizeAll")} />
              </FieldGroup>
              <FieldGroup label={t("settingRollout.confirmMinutes")}>
                <div className="flex items-center gap-2">
                  <Input type="number" min={1} max={60} value={minutes} onChange={(e) => setMinutes(e.target.value)} />
                  <InfoTip text={t("settingRollout.confirmHint")} />
                </div>
              </FieldGroup>
            </div>
            <div className="sticky bottom-0 z-10 flex flex-wrap justify-end gap-2 border-t border-slate-100 bg-white pb-1 pt-3" data-testid="setting-rollout-footer">
              {mode === "apply" && <Button type="button" variant="ghost" onClick={() => setStep("value")}>{t("settingRollout.back")}</Button>}
              <Button type="button" variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
              <Button type="submit" disabled={chosen.length === 0 || busy} loading={busy} aria-describedby="setting-check-reason">{t("settingRollout.toPreview")}</Button>
              {chosen.length === 0 && <p id="setting-check-reason" className="basis-full text-right text-xs text-slate-600" data-testid="setting-rollout-check-reason">{t("settingRollout.cantStart.firewall")}</p>}
              {startError}
            </div>
          </form>
        )}

        {step === "review" && preview && (
          <div className="space-y-4">
            <PreviewTable preview={preview} />
            {(preview.skipped_unchanged?.length ?? 0) > 0 && <p className="text-sm text-slate-600" data-testid="setting-skipped">{t("settingRollout.skipped", { names: preview.skipped_unchanged!.join(", ") })}</p>}
            <Notes preview={preview} confirmed={confirmed} onToggle={(code, on) => setConfirmed((c) => (on ? [...c, code] : c.filter((x) => x !== code)))} />
            {!preview.can_execute && preview.blocks.length === 0 && <p className="text-sm text-slate-600">{t("settingRollout.nothingToDo")}</p>}
            {preview.boot_tunable && <p className="text-sm text-amber-700" data-testid="setting-boot-note">{t("settingRollout.bootNote")}</p>}
            {canaryLeftOut && (
              <p className="text-sm text-amber-700" data-testid="setting-canary-left-out">
                {effectiveCanary ? t("settingRollout.canaryLeftOut", { name: nameOf(canary), next: nameOf(effectiveCanary) }) : t("settingRollout.canaryLeftOutNone", { name: nameOf(canary) })}
              </p>
            )}
            {effectiveCanary && canaryInPair && chosen.length > 1 && preview.waves.length <= 1 && <p className="text-sm text-amber-700" data-testid="setting-canary-together">{t("settingRollout.canaryTogether", { name: nameOf(effectiveCanary) })}</p>}
            <p className="text-xs text-slate-500">{t("settingRollout.waveNote", { minutes: preview.options.confirm_minutes })}</p>
            <div className="sticky bottom-0 z-10 flex flex-wrap justify-end gap-2 border-t border-slate-100 bg-white pb-1 pt-3" data-testid="setting-rollout-footer">
              <Button type="button" variant="ghost" onClick={() => { setStep("targets"); setNotice(null); }}>{t("settingRollout.back")}</Button>
              <Button type="button" variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
              <PermissionLock missing={lacksOperate} text={t("settingRollout.lockOperate")}>
                <Button type="button" onClick={() => void start()} disabled={!canStart} loading={busy} aria-describedby="setting-start-reason">{requestsApproval ? t("approvals.requestButton") : t("settingRollout.start")}</Button>
              </PermissionLock>
              <StartReason preview={preview} confirmed={confirmed} id="setting-start-reason" />
              {startError}
            </div>
          </div>
        )}
      </div>
    </Modal>
  );
}

/** The reason "Start roll-out" is off, next to the button (not only a note somewhere above): a block, nothing to do, or boxes not ticked yet. Nothing while it can start. */
export function StartReason({ preview, confirmed, id }: { preview: RolloutPreview; confirmed: string[]; id: string }) {
  const { t } = useLanguage();
  const why = startBlock(preview, confirmed);
  if (!why) return null;
  const text = why.kind === "blocked"
    ? (why.block ? t("settingRollout.cantStart.blocked", { reason: rolloutRiskText(t, "blocks", why.block) }) : t("settingRollout.cantStart.blockedGeneric"))
    : t(`settingRollout.cantStart.${why.kind}`);
  return <p id={id} className="basis-full text-right text-xs text-slate-600" data-testid="setting-rollout-start-reason">{text}</p>;
}

export function PreviewTable({ preview }: { preview: RolloutPreview }) {
  const { t } = useLanguage();
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm" data-testid="setting-rollout-preview">
        <caption className="sr-only">{t("settingRollout.previewTable")}</caption>
        <thead className="text-xs uppercase text-slate-500">
          <tr>
            <th scope="col" className="py-1 pr-3">{t("settingRollout.col.host")}</th>
            <th scope="col" className="py-1 pr-3">{t("settingRollout.col.wave")}</th>
            <th scope="col" className="py-1 pr-3">{t("settingRollout.col.now")}</th>
            <th scope="col" className="py-1 pr-3">{t("settingRollout.col.then")}</th>
            <th scope="col" className="py-1">{t("settingRollout.col.what")}</th>
          </tr>
        </thead>
        <tbody>
          {preview.rows.map((row) => (
            <tr key={row.host_id} className="border-t border-slate-100" data-testid={`setting-row-${row.host_name}`}>
              <td className="py-1 pr-3">
                {row.host_name}
                {row.sync_role === "source" && <Badge tone="neutral" className="ml-2">{t("settingRollout.role.source")}</Badge>}
                {row.sync_role === "receiver" && <Badge tone="neutral" className="ml-2">{t("settingRollout.role.receiver")}</Badge>}
              </td>
              <td className="py-1 pr-3 tabular-nums">{row.wave + 1}</td>
              <td className="py-1 pr-3 font-mono text-xs text-slate-600">{valueOf(preview.kind, row.before) || (row.default ? `${row.default} (${t("settingRollout.builtIn")})` : "–")}</td>
              <td className="py-1 pr-3 font-mono text-xs text-slate-600">{row.action === "del" ? "–" : valueOf(preview.kind, row.send) || "–"}</td>
              <td className="py-1">
                <Badge tone={row.change ? "info" : "neutral"}>{t(`settingRollout.action.${row.action}`)}</Badge>
                {row.type && preview.kind === "tunable" && row.change && (
                  <Badge tone={row.type === "t" ? "warning" : "neutral"} className="ml-2">{t(row.type === "t" ? "network.tunableType.boot" : "network.tunableType.runtime")}</Badge>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Blocks that are a rule of OPNexus, not an error of the firewall. */
const PROTECTION_BLOCKS = ["tunable_ktls_protects_api", "tunable_blocked"];

export function Notes({ preview, confirmed, onToggle }: { preview: RolloutPreview; confirmed: string[]; onToggle: (code: string, on: boolean) => void }) {
  const { t } = useLanguage();
  const codes = [...new Set(preview.risks.map((r) => r.code))];
  return (
    <div className="space-y-3">
      {groupFindings(preview.blocks, (b) => rolloutRiskText(t, "blocks", b)).map((g, i) => (
        // a protection rule (OPNexus does not write this on purpose) is an explanation, not a failure: amber, not red
        <p key={`${g.items[0].code}:${i}`} role="alert" className={PROTECTION_BLOCKS.includes(g.items[0].code) ? "rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900" : "rounded-lg border border-red-300 bg-red-50 p-3 text-sm text-red-800"}>{groupLabel(g)}</p>
      ))}
      {codes.length > 0 && (
        <div className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900" data-testid="setting-rollout-risks">
          <p className="mb-1 flex items-center gap-2 font-medium"><AlertTriangle size={16} aria-hidden="true" /> {t("settingRollout.riskTitle")}</p>
          <ul className="space-y-2">
            {codes.map((code) => (
              <li key={code}>
                <label className="flex items-start gap-2">
                  <input type="checkbox" className="mt-1" checked={confirmed.includes(code)} onChange={(e) => onToggle(code, e.target.checked)} data-testid={`setting-ack-${code}`} />
                  <span>{groupFindings(preview.risks.filter((r) => r.code === code), (r) => rolloutRiskText(t, "risks", r)).map((g, i) => <span key={i} className="block">{groupLabel(g)}</span>)}</span>
                </label>
              </li>
            ))}
          </ul>
        </div>
      )}
      {preview.warnings.length > 0 && (
        <ul className="list-disc space-y-1 pl-5 text-sm text-slate-600">
          {groupFindings(preview.warnings, (w) => rolloutRiskText(t, "warnings", w)).map((g, i) => <li key={`${g.items[0].code}:${i}`}>{groupLabel(g)}</li>)}
        </ul>
      )}
    </div>
  );
}
