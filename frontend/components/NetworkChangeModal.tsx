"use client";

import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { FieldGroup, Input, Select } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { useToast } from "@/components/ui/Toast";
import { useApproval } from "@/components/ApprovalRequestDialog";
import { FieldSections } from "@/components/network/FieldSections";
import { HaSyncNotice } from "@/components/network/HaSyncNow";
import {
  api,
  NetworkAction,
  NetworkChangePreview,
  NetworkChangeResult,
  NetworkKind,
  NetworkTemplate,
} from "@/lib/api";
import { liveCheckBase, liveCheckKey } from "@/lib/dnsDiag";
import { DNS_KINDS, FieldDef, fieldLabelKey, KIND_FIELDS, SETTINGS_KINDS } from "@/lib/networkKinds";
import { riskParams, valueLabel } from "@/lib/networkPreview";
import { inverseChange, UndoChange } from "@/lib/networkUndo";
import { AlertTriangle } from "lucide-react";
import { useEffect, useState } from "react";

interface Props {
  hostId: string;
  hostName: string;
  kind: NetworkKind;
  action: NetworkAction;
  uuid?: string;
  /** Values to start a new object with (e.g. the device being assigned). */
  preset?: Record<string, string>;
  /** Other nodes of the same cluster; after an add the same object can be created there too. */
  peers?: { id: string; name: string }[];
  onTransfer?: (peer: { id: string; name: string }, fields: Record<string, string>) => void;
  /** Opens the dialog as the counter-change to a change of the history (P2-21): the change to start from and the line that says which change it takes back. */
  undoStart?: { change: UndoChange; banner: string; eventId?: string };
  onClose: () => void;
  onDone: () => void;
}

// What only the dialog of a counter-change needs (WP-18). `override` wins over what the firewall holds (the "before" values of an edit that is taken back).
interface DialogProps extends Props {
  override?: Record<string, string>;
  /** This dialog holds the counter-change to an earlier change of the user. */
  undoOf?: boolean;
  /** The line above the form of a counter-change; the default says "to your last change". */
  banner?: string;
  /** The history entry this dialog takes back (P2-21): sent with the execute, so the server refuses a second undo of it. */
  undoEventId?: string;
  /** Offers "Undo" in the result; called with the counter-change, never writes anything itself. */
  onUndo?: (change: UndoChange) => void;
}

type Step = "form" | "review" | "done";

/** An empty select list must never turn into the text "[]" (LBC-3): older answers and presets may still carry it. */
function noEmptyList(values: Record<string, string>): Record<string, string> {
  return Object.fromEntries(Object.entries(values).map(([k, v]) => [k, v === "[]" ? "" : v]));
}

/** A switch of the dialog that removes other fields (1.46 V2a "Remove the key") is on and names this one. */
function removedBySwitch(f: FieldDef, kind: NetworkKind, values: Record<string, string>): boolean {
  return KIND_FIELDS[kind].some((v) => v.virtual && v.removes?.includes(f.name) && values[v.name] === "1");
}

function isLocked(f: FieldDef, values: Record<string, string>, kind: NetworkKind): boolean {
  return (!!f.lockedBy && values[f.lockedBy.field] === f.lockedBy.value) || removedBySwitch(f, kind, values);
}

/** The note of a locked field: the key that is being removed, or the Kea option that overwrites the value. */
function lockHint(f: FieldDef, kind: NetworkKind, values: Record<string, string>, t: (key: string) => string): string {
  return removedBySwitch(f, kind, values) ? t("network.hint.keaDdnsKeyLocked") : t("network.hint.autocollectLocked");
}

function isVisible(f: FieldDef, values: Record<string, string>): boolean {
  if (f.showIf && !f.showIf(values)) return false;
  if (!f.when) return true;
  const wanted = Array.isArray(f.when.value) ? f.when.value : [f.when.value];
  return wanted.includes(values[f.when.field] ?? "");
}

function ChangeDialog({ hostId, hostName, kind, action, uuid, preset, override, undoOf, banner, undoEventId, onUndo, peers, onTransfer, onClose, onDone }: DialogProps) {
  const { t, errorMessage } = useLanguage();
  const toast = useToast();
  const approval = useApproval();
  // While the request dialog is open this one must not close with it (Escape reaches both).
  const [asking, setAsking] = useState(false);
  const [step, setStep] = useState<Step>(action === "del" ? "review" : "form");
  const [template, setTemplate] = useState<NetworkTemplate | null>(null);
  const [values, setValues] = useState<Record<string, string>>({});
  // What the firewall holds right now (edit only) — the baseline for "what did the user change".
  const [initial, setInitial] = useState<Record<string, string>>({});
  // The values the form started with (a counter-change from the history: the old values). An edit makes it another change, so the history entry is not marked (G4 fix).
  const [started, setStarted] = useState<Record<string, string> | null>(null);
  const [plan, setPlan] = useState<NetworkChangePreview | null>(null);
  const [result, setResult] = useState<NetworkChangeResult | null>(null);
  const [acknowledged, setAcknowledged] = useState(false);
  const [typedHost, setTypedHost] = useState("");
  const [busy, setBusy] = useState(false);
  const [sent, setSent] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);

  // The form starts from what the firewall itself offers for a new object (defaults + valid choices).
  useEffect(() => {
    if (action === "del") return;
    Promise.all([
      api.getNetworkTemplate(hostId, kind),
      // a settings object has no uuid: the route ignores the one it is given, the dialog never sends one
      action === "set" && (uuid || SETTINGS_KINDS.has(kind)) ? api.getNetworkItem(hostId, kind, uuid ?? "settings") : Promise.resolve({} as Record<string, string>),
    ])
      .then(([tpl, current]) => {
        setTemplate(tpl);
        const base = noEmptyList(Object.fromEntries(Object.entries(tpl).map(([k, v]) => [k, v.value])));
        const held = noEmptyList(current);
        setInitial(held);
        const first = { ...base, ...held, ...(preset ?? {}), ...(override ?? {}) };
        setStarted(first);
        setValues(first);   // a preset wins over what the firewall holds: "Fix in OPNexus" opens an edit with the safe value in it
      })
      .catch((e) => setError(errorMessage(e, "network.change.loadFailed")));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hostId, kind, action]);

  useEffect(() => {
    if (action === "del") void loadPreview({});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  /** The history entry is named only while the form still holds what the counter-change started with: the server marks the entry as taken back only for the exact counter-change. */
  function markerStillValid(): boolean {
    if (!undoEventId) return false;
    if (action === "del") return true;
    if (started === null) return false;
    return [...new Set([...Object.keys(started), ...Object.keys(values)])].every((k) => (values[k] ?? "") === (started[k] ?? ""));
  }

  /** For an edit only the fields that really changed are sent. */
  function changedFields(): Record<string, string> {
    const visible = KIND_FIELDS[kind].filter((f) => isVisible(f, values) && !isLocked(f, values, kind));
    const out: Record<string, string> = {};
    for (const f of visible) {
      if (f.virtual) {
        // a switch of the dialog is never sent itself; when it is on, the fields it removes go out empty (and nothing else of them)
        if (values[f.name] === "1") for (const name of f.removes ?? []) out[name] = "";
        continue;
      }
      const current = values[f.name] ?? "";
      if (action === "set" && f.type !== "password" && current === (initial[f.name] ?? "")) continue;
      if (f.type === "password" && !current) continue;
      // A list of choices the firewall does not have yet (no own Kea option, no dnsmasq tag) is never sent with a new object: the firewall refuses a value that is not in its list (LBC-3).
      if (action === "add" && f.type === "multiselect" && (current === "" || (template?.[f.name]?.options ?? []).filter((o) => o.value !== "").length === 0)) continue;
      if (action === "add" && current === "" && f.type !== "check") continue;
      out[f.name] = current;
    }
    return out;
  }

  async function loadPreview(fields: Record<string, string>) {
    setBusy(true);
    setError(null);
    try {
      setPlan(await api.previewNetworkChange(hostId, { kind, action, uuid, fields }));
      setStep("review");
    } catch (e) {
      setError(errorMessage(e, "network.change.previewFailed"));
    } finally {
      setBusy(false);
    }
  }

  async function apply() {
    if (!plan) return;
    setBusy(true);
    setError(null);
    try {
      const fields = action === "del" ? {} : changedFields();
      setSent(fields);
      setAsking(true);
      // The request keeps the call (a password, if the change has one, goes to the server's secret store, not into this dialog).
      // The codes of the risks that are on screen: the server refuses the change when it finds others when it runs (Q7-03, NETWORK_ACK_STALE).
      const shown = plan.risks.map((r) => r.code);
      const out = await approval.guard(() => api.executeNetworkChange(hostId, { kind, action, uuid, fields }, plan.token, acknowledged, shown, markerStillValid() ? undoEventId : undefined));
      if (out.pending) return;
      const res = out.value;
      setResult(res);
      setStep("done");
      toast.show(t("network.change.applied"), "success");
      onDone();
    } catch (e) {
      setError(errorMessage(e, "network.change.applyFailed"));
    } finally {
      setBusy(false);
      setAsking(false);
    }
  }

  // First visible field whose value the firewall would refuse (only fields the user typed into).
  const invalidField = KIND_FIELDS[kind].find(
    (f) => (f.pattern || f.valid) && isVisible(f, values) && (values[f.name] ?? "") !== "" && !((f.pattern?.test(values[f.name]) ?? true) && (f.valid?.(values[f.name], values) ?? true)),
  );
  // A folded group of a settings form (Advanced) opens by itself when a preset, an undo or an edit lies inside it.
  const openGroups = new Set<string>(
    KIND_FIELDS[kind]
      .filter((f) => f.group && (f.name in (preset ?? {}) || f.name in (override ?? {}) || (values[f.name] ?? "") !== (initial[f.name] ?? "")))
      .map((f) => f.group as string),
  );
  const needsTypedHost = !!plan?.requires_acknowledgement;
  const canApply = !!plan && plan.can_execute && !busy && (!needsTypedHost || (acknowledged && typedHost === hostName));
  // The way back of a finished change: only for the DNS and DHCP kinds (inverseChange says null for the rest).
  const undo = onUndo && plan && result ? inverseChange(kind, action, uuid, result.uuid, plan.changes) : null;
  // The sync of a pair copies Unbound (not dnsmasq) to the partner: only then is a manual transfer pointless (F-DNS-3).
  const syncedUnbound = DNS_KINDS.has(kind) && !kind.startsWith("dnsmasq_") && plan?.ha_sync?.role === "source";
  // The automatic sync is on for this pair (the server hints carry `auto` only then) and this firewall is the source of the item the change travels with.
  const autoCarried = (result?.ha_sync ?? []).some((h) => h.auto !== undefined);
  // The table behind the dialog is read again when the dialog is closed (live test H, F-H8c: it showed the old description for a moment after a change that was applied).
  const finish = () => { if (result) onDone(); onClose(); };

  return (
    <Modal title={t(`network.change.title.${action}`, { kind: t(`network.kinds.${kind}`) })} onClose={() => { if (!asking) finish(); }}>
      <div className="max-h-[70vh] space-y-4 overflow-y-auto pr-1">
        {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
        {undoOf && step !== "done" && <p className="text-xs font-medium text-slate-600" data-testid="network-undo-banner">{banner ?? t("network.change.undoBanner")}</p>}

        {step === "form" && (
          <form
            className="space-y-4"
            onSubmit={(e) => {
              e.preventDefault();
              void loadPreview(changedFields());
            }}
          >
            {!template && !error && <p className="text-sm text-slate-500">{t("common.loading")}</p>}
            {template && (
              <FieldSections
                fields={KIND_FIELDS[kind].filter((f) => (template[f.name] !== undefined || f.virtual) && isVisible(f, values))}
                open={openGroups}
                render={(f) => (
                  <FieldGroup key={f.name} label={t(fieldLabelKey(kind, f.name))} hint={isLocked(f, values, kind) ? lockHint(f, kind, values, t) : f.hint ? t(f.hint) : undefined}>
                    {f.type === "select" ? (
                      <Select disabled={isLocked(f, values, kind)} value={values[f.name] ?? ""} onChange={(e) => setValues({ ...values, [f.name]: e.target.value })}>
                        {/* A blank form holds "" for a choice the firewall offers without an empty entry (the host override of an alias): the browser would show the first entry
                            while the value stays empty. The empty state gets its own entry, so nothing looks chosen that is not (1.46, H2). */}
                        {!(template[f.name].options ?? []).some((o) => o.value === (values[f.name] ?? "")) && (
                          <option value={values[f.name] ?? ""} disabled={(values[f.name] ?? "") === ""}>{(values[f.name] ?? "") === "" ? t("network.change.pleaseChoose") : values[f.name]}</option>
                        )}
                        {(template[f.name].options ?? []).map((o) => (
                          <option key={o.value} value={o.value}>{o.label || o.value}</option>
                        ))}
                      </Select>
                    ) : f.type === "multiselect" ? (
                      // A list of ids that the firewall names in its choices (own options, dnsmasq tags): one box each, the value is the comma list.
                      <div className="space-y-1" data-testid={`multiselect-${f.name}`}>
                        {(template[f.name].options ?? []).filter((o) => o.value !== "").map((o) => {
                          const chosen = (values[f.name] ?? "").split(",").filter(Boolean);
                          return (
                            <label key={o.value} className="flex items-center gap-2 text-sm">
                              <input
                                type="checkbox"
                                checked={chosen.includes(o.value)}
                                disabled={!chosen.includes(o.value) && f.choiceAllowed ? !f.choiceAllowed(chosen, o.value) : false}
                                onChange={(e) =>
                                  setValues({ ...values, [f.name]: (e.target.checked ? [...chosen, o.value] : chosen.filter((c) => c !== o.value)).join(",") })
                                }
                              />
                              {o.label || o.value}
                            </label>
                          );
                        })}
                        {(template[f.name].options ?? []).filter((o) => o.value !== "").length === 0 && <p className="text-sm text-slate-500">{t("network.change.noChoices")}</p>}
                      </div>
                    ) : f.type === "check" ? (
                      <label className="flex items-center gap-2 text-sm">
                        <input
                          type="checkbox"
                          checked={values[f.name] === "1"}
                          onChange={(e) => setValues({ ...values, [f.name]: e.target.checked ? "1" : "0" })}
                        />
                        {f.name === "enabled" && kind !== "route" ? t("network.field.enabledGeneric") : t(f.label ? `${f.label}Hint` : `network.field.${f.name}Hint`)}
                      </label>
                    ) : (
                      <>
                        <Input
                          type={f.type === "password" ? "password" : "text"}
                          autoComplete="off"
                          disabled={isLocked(f, values, kind)}
                          className={isLocked(f, values, kind) ? "bg-slate-100 text-slate-500" : undefined}
                          value={values[f.name] ?? ""}
                          placeholder={f.type === "password" && action === "set" && (!f.setFlag || values[f.setFlag] === "1") ? t("network.change.keepUnchanged") : undefined}
                          onChange={(e) => setValues({ ...values, [f.name]: e.target.value })}
                        />
                        {f.setFlag && (
                          <p className="mt-1 text-xs text-slate-500" data-testid={`secret-state-${f.name}`}>
                            {t(values[f.setFlag] === "1" ? "network.change.secretSet" : "network.change.secretNotSet")}
                          </p>
                        )}
                      </>
                    )}
                  </FieldGroup>
                )}
              />
            )}
            {invalidField && <p role="alert" className="text-sm text-red-600">{t(invalidField.hint ?? "network.change.invalidValue")}</p>}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
              <Button type="submit" disabled={!template || busy || !!invalidField} loading={busy}>{t("network.change.toPreview")}</Button>
            </div>
          </form>
        )}

        {step === "review" && plan && (
          <div className="space-y-4">
            {plan.blocks.map((b) => (
              <p key={b.code} className="rounded-lg border border-red-300 bg-red-50 p-3 text-sm text-red-800">
                {t(`network.blocks.${b.code}`, riskParams(t, b))}
              </p>
            ))}
            {plan.risks.length > 0 && (
              <div className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900">
                <p className="mb-1 flex items-center gap-2 font-medium">
                  <AlertTriangle size={16} aria-hidden /> {t("network.change.riskTitle")}
                </p>
                <ul className="list-disc space-y-1 pl-5">
                  {plan.risks.map((r) => <li key={r.code}>{t(`network.risks.${r.code}`, riskParams(t, r))}</li>)}
                </ul>
              </div>
            )}
            {plan.warnings.length > 0 && (
              <ul className="list-disc space-y-1 pl-5 text-sm text-slate-600">
                {plan.warnings.map((w) => <li key={w.code}>{t(`network.warnings.${w.code}`, riskParams(t, w))}</li>)}
              </ul>
            )}
            {plan.changes.length === 0 ? (
              <p className="text-sm text-slate-500">{t("network.change.noChanges")}</p>
            ) : (
              <table className="w-full text-left text-sm">
                <thead className="text-xs uppercase text-slate-500">
                  <tr>
                    <th className="py-1 pr-3">{t("network.change.col.field")}</th>
                    <th className="py-1 pr-3">{t("network.change.col.before")}</th>
                    <th className="py-1">{t("network.change.col.after")}</th>
                  </tr>
                </thead>
                <tbody>
                  {plan.changes.map((c) => (
                    <tr key={c.field} className="border-t border-slate-100">
                      <td className="py-1 pr-3">{t(fieldLabelKey(kind, c.field))}</td>
                      <td className="py-1 pr-3 font-mono text-xs text-slate-500" title={valueLabel(plan, c.field, c.before) ? (c.before ?? undefined) : undefined}>{valueLabel(plan, c.field, c.before) ?? c.before ?? "–"}</td>
                      <td className="py-1 font-mono text-xs" title={valueLabel(plan, c.field, c.after) ? (c.after ?? undefined) : undefined}>{valueLabel(plan, c.field, c.after) ?? c.after ?? "–"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            <p className="text-xs text-slate-500">{t("network.change.backupNote")}</p>
            {needsTypedHost && (
              <div className="space-y-2 rounded-lg border border-slate-200 p-3">
                <label className="flex items-start gap-2 text-sm">
                  <input type="checkbox" className="mt-1" checked={acknowledged} onChange={(e) => setAcknowledged(e.target.checked)} />
                  <span>{t("network.change.ack", { host: hostName })}</span>
                </label>
                <FieldGroup label={t("network.change.typeHost", { host: hostName })}>
                  <Input value={typedHost} onChange={(e) => setTypedHost(e.target.value)} autoComplete="off" />
                </FieldGroup>
              </div>
            )}
            <div className="flex justify-end gap-2">
              {action !== "del" && <Button type="button" variant="ghost" onClick={() => setStep("form")}>{t("network.change.back")}</Button>}
              <Button type="button" variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
              <Button type="button" onClick={apply} disabled={!canApply} loading={busy}>{approval.requires([hostId]) ? t("approvals.requestButton") : t("network.change.apply")}</Button>
            </div>
          </div>
        )}

        {step === "done" && result && (
          <div className="space-y-3">
            <p className="flex items-center gap-2 text-sm">
              <Badge tone={result.verified ? "success" : "warning"}>
                {result.verified ? t(result.status === "applied_loading" ? "network.change.appliedLoading" : "network.change.verified") : t("network.change.notVerified")}
              </Badge>
            </p>
            {result.status === "applied_loading" && <p className="text-sm text-slate-600" data-testid="network-loading-note">{t("network.change.loadingNote")}</p>}
            {result.live_check && (
              // P2-12: what Unbound answers now. Extra information: it says nothing about whether the change was saved correctly (that is the badge above).
              // P2-18: for a blocklist policy the answer is the one of the blocklist test (Block or Pass), with its own texts.
              <p className="text-sm text-slate-600" data-testid="network-live-check">
                <Badge tone={result.live_check.match === true ? "success" : result.live_check.match === false ? "warning" : "neutral"}>
                  {t(`${liveCheckBase(result.live_check)}.${liveCheckKey(result.live_check)}.badge`)}
                </Badge>{" "}
                {t(`${liveCheckBase(result.live_check)}.${liveCheckKey(result.live_check)}.text`, {
                  name: result.live_check.name, expected: result.live_check.expected, answered: result.live_check.answered.join(", ") || t("network.change.liveCheck.nothing"),
                })}
              </p>
            )}
            {!result.verified && (
              <p className="text-sm text-amber-700">
                {result.mismatches.includes("unreadable")
                  ? t("network.change.unreachable", { host: hostName })
                  : result.mismatches.includes("carp_vip_inactive")
                  ? t("network.change.carpInactive")
                  : result.mismatches.includes("kea_not_running")
                  ? t("network.change.keaNotRunning")
                  : result.mismatches.includes("dnsmasq_not_running")
                  ? t("network.change.dnsmasqNotRunning")
                  : result.mismatches.includes("dhcrelay_not_running")
                  ? t("network.change.dhcrelayNotRunning")
                  : t("network.change.mismatch", { fields: result.mismatches.join(", ") })}
              </p>
            )}
            <HaSyncNotice hostId={hostId} hostName={hostName} hints={result.ha_sync} />
            <p className="text-xs text-slate-500">{t("network.change.backupId", { id: result.backup_id })}</p>
            {undo && (
              // The counter-change is a change like any other: it opens the dialog again (preview, risks, acknowledgement, approval).
              <div className="space-y-2 rounded-lg border border-slate-200 p-3" data-testid="network-undo">
                <p className="text-sm text-slate-600">{t("network.change.undoHint")}</p>
                {kind === "dns_host" && action === "del" && plan?.warnings.some((w) => w.code === "dns_host_aliases_deleted") && (
                  <p className="text-sm text-amber-700">{t("network.change.undoAliases")}</p>
                )}
                <Button type="button" variant="outline" onClick={() => onUndo?.(undo)}>{t("network.change.undo")}</Button>
              </div>
            )}
            {action === "add" && peers && peers.length > 0 && onTransfer && autoCarried && (
              // The automatic sync is on for this pair and the partner is its sync target (live test H, F-H8b): the note above says what it did; a second write on the partner
              // would be overwritten or blocked, so no transfer is offered and no "sync now" is suggested.
              <p className="rounded-lg border border-slate-200 p-3 text-sm text-slate-600" data-testid="network-transfer-by-auto">{t("network.change.transferByAuto", { hosts: peers.map((p) => p.name).join(", ") })}</p>
            )}
            {action === "add" && peers && peers.length > 0 && onTransfer && syncedUnbound && !autoCarried && (
              // The sync of this pair copies Unbound to the partner itself; a second write there would be overwritten (F-DNS-3).
              <p className="rounded-lg border border-slate-200 p-3 text-sm text-slate-600">{t("network.change.transferBySync", { hosts: peers.map((p) => p.name).join(", ") })}</p>
            )}
            {action === "add" && peers && peers.length > 0 && onTransfer && !syncedUnbound && !autoCarried && (
              <div className="space-y-2 rounded-lg border border-slate-200 p-3">
                <p className="text-sm text-slate-600">{t("network.change.transferHint")}</p>
                <div className="flex flex-wrap gap-2">
                  {peers.map((peer) => (
                    <Button key={peer.id} type="button" variant="outline" onClick={() => onTransfer(peer, sent)}>
                      {t("network.change.transfer", { host: peer.name })}
                    </Button>
                  ))}
                </div>
              </div>
            )}
            <div className="flex justify-end">
              <Button type="button" onClick={finish}>{t("common.close")}</Button>
            </div>
          </div>
        )}
      </div>
    </Modal>
  );
}

/**
 * The change dialog. After a change of the DNS/DHCP strand the result offers "Undo": that opens the same dialog again with the counter-change
 * (preview, risks, acknowledgement by typing the firewall name, approval duty, audit entry), so it is held to the rules of every change (J8).
 */
export function NetworkChangeModal({ undoStart, ...props }: Props) {
  const [undone, setUndone] = useState<{ change: UndoChange; round: number } | null>(undoStart ? { change: undoStart.change, round: 1 } : null);
  if (!undone) return <ChangeDialog {...props} onUndo={(change) => setUndone({ change, round: 1 })} />;
  const { change, round } = undone;
  return (
    <ChangeDialog
      key={round}
      hostId={props.hostId}
      hostName={props.hostName}
      kind={change.kind}
      action={change.action}
      uuid={change.uuid}
      preset={change.action === "add" ? change.fields : undefined}
      override={change.action === "set" ? change.fields : undefined}
      undoOf
      banner={round === 1 ? undoStart?.banner : undefined}
      undoEventId={round === 1 ? undoStart?.eventId : undefined}
      onUndo={(next) => setUndone({ change: next, round: round + 1 })}
      onClose={props.onClose}
      onDone={props.onDone}
    />
  );
}
