"use client";

// 1.45 K3: the button "Copy configuration to partner now" on the Kea HA card. It opens a dialog that says what the trigger does (the preview of the
// server: who receives, what is copied, what is restarted), asks for the confirmation (tick and the firewall's name, like every change that restarts
// a service) and shows what happened afterwards. The sync is OPNsense's own: `core/hasync_status/restart/...` on this firewall copies EVERY ticked
// sync item to the partner and restarts the service there. Nothing here reads or shows a secret.
import { useApproval } from "@/components/ApprovalRequestDialog";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { FieldGroup, Input } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { useToast } from "@/components/ui/Toast";
import { api } from "@/lib/api";
import { formatKey, formatKeyWithNote } from "@/lib/driftDisplay";
import { HaSyncAuto, HaSyncEffect, HaSyncHint, HaSyncItem, HaSyncPending, HaSyncPreview, HaSyncResult, WaitingArea, blockText, syncKey } from "@/lib/haSync";
import { riskParams } from "@/lib/networkPreview";
import { useHolds } from "@/lib/usePermissions";
import { AlertTriangle, CheckCircle2 } from "lucide-react";
import { useEffect, useState } from "react";

/** What the sync carries along, per ticked area the comparison knows: counts and keys (never values). The sync copies EVERY ticked area, so this is what goes with it. */
function PendingList({ pending, t }: { pending: HaSyncPending; t: (key: string, params?: Record<string, string>) => string }) {
  const name = (id: string) => {
    const key = `hasync.item.${id}`;
    const text = t(key);
    return text === key ? id : text;
  };
  return (
    <div className="space-y-2 rounded-lg border border-slate-200 p-3 text-sm" data-testid="hasync-pending">
      <p className="font-medium text-slate-700">{t("hasync.pending.title")}</p>
      {!pending.readable && <p className="text-slate-600">{t("hasync.pending.unreadable")}</p>}
      {pending.readable && pending.areas.length === 0 && <p className="text-slate-600">{t("hasync.pending.none")}</p>}
      {pending.areas.map((a) => (
        <div key={a.item} data-testid={`hasync-area-${a.item}`}>
          <p className="text-slate-700">
            {name(a.item)}: {t("hasync.pending.counts", { pending: String(a.pending), overdue: String(a.overdue), other: String(a.other) })}
          </p>
          <ul className="list-disc pl-5 font-mono text-xs text-slate-600">
            {a.rows.map((r) => (
              <li key={`${r.category}:${r.key}`}>{formatKeyWithNote(r.category, r.key, t(`hasync.pending.status.${r.status}`), t)}</li>
            ))}
            {a.more > 0 && <li className="font-sans">{t("hasync.pending.more", { count: String(a.more) })}</li>}
          </ul>
        </div>
      ))}
      {pending.unlisted.length > 0 && <p className="text-slate-600">{t("hasync.pending.unlisted", { items: pending.unlisted.map(name).join(", ") })}</p>}
    </div>
  );
}

/** Did the sync bring it over? Said in words, with the rows that are still different and the answers of the partner's resolver. */
function EffectView({ effect, t }: { effect: HaSyncEffect; t: (key: string, params?: Record<string, string>) => string }) {
  return (
    <div className="space-y-1 text-sm" data-testid="hasync-effect">
      <p className="flex items-center gap-2">
        <Badge tone={effect.arrived === true ? "success" : effect.arrived === false ? "warning" : "neutral"}>
          {t(effect.arrived === true ? "hasync.effect.arrived" : effect.arrived === false ? "hasync.effect.notArrived" : "hasync.effect.unknown")}
        </Badge>
      </p>
      {effect.reasons.includes("still_different") && (
        <div className="text-amber-700" data-testid="hasync-effect-remaining">
          <p>{t("hasync.effect.stillDifferent", { count: String(effect.remaining_count) })}</p>
          <ul className="list-disc pl-5 font-mono text-xs">{effect.remaining.map((r) => <li key={`${r.category}:${r.key}`}>{formatKey(r.category, r.key, t)}</li>)}</ul>
        </div>
      )}
      {effect.reasons.includes("drift_unreadable") && <p className="text-slate-600">{t("hasync.effect.unreadable")}</p>}
      {(effect.not_asked ?? []).map((n) => <p key={n.host} className="text-slate-600" data-testid="hasync-effect-not-asked">{t(`hasync.effect.notAsked.${n.reason}`, { host: n.host })}</p>)}
      {effect.answers.length > 0 && (
        <ul className="space-y-0.5 text-slate-700" data-testid="hasync-effect-answers">
          {effect.answers.map((a) => (
            <li key={`${a.host}:${a.name}:${a.type}`}>{t(`hasync.effect.answer.${a.answered === true ? "yes" : a.answered === false ? "no" : "unknown"}`, { host: a.host, name: a.name })}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** What the relay sync found out that the state of the relays alone does not say (the same two texts in the dialog of the click and in the box of the automatic sync):
 *  `dhcrelay_not_listed` (the partner does not list a relay of the source, so it was not restarted) and `dhcrelay_stale_on_partner` (the partner still has a relay that the
 *  source does not have: OPNsense does not copy an empty relay section), `dhcrelay_process_may_run` (a relay that is only switched off or gone here: the partner's configuration
 *  is right, but its process was not stopped), and for the areas of the comparison (dnsmasq hosts and ranges) `last_entries_on_partner` (the same
 *  family: this firewall has none left, so the partner keeps its last entries). */
function RelayMismatches({ mismatches, effect, t, className = "" }: { mismatches: string[] | undefined; effect?: HaSyncEffect | null; t: (key: string, params?: Record<string, string>) => string; className?: string }) {
  const found = mismatches ?? [];
  return (
    <>
      {found.includes("dhcrelay_not_listed") && <p className={className} data-testid="hasync-not-listed">{t("hasync.relay.notListed")}</p>}
      {found.includes("last_entries_on_partner") && <p className={className} data-testid="hasync-last-entries">{t("hasync.lastEntries", { count: String(effect?.left_on_partner || 1) })}</p>}
      {found.includes("dhcrelay_stale_on_partner") && <p className={className} data-testid="hasync-stale-on-partner">{t("hasync.relay.staleOnPartner")}</p>}
      {found.includes("dhcrelay_process_may_run") && <p className={className} data-testid="hasync-process-may-run">{t("hasync.relay.processMayRun")}</p>}
    </>
  );
}

/** What the click's preview shows, for the automatic sync too: the warnings and what the sync carries along (counts and keys). */
function AutoDetails({ auto, t }: { auto: HaSyncAuto; t: (key: string, params?: Record<string, string>) => string }) {
  // "The partner does not list the service yet, a first call via ntpd copies it" is a statement about what the sync WILL do: once it ran it is done, and the green box
  // would read like a contradiction of "applied and checked" (live test H, F-H5)
  const ran = auto.status === "applied" || auto.status === "unverified";
  const warnings = (auto.warnings ?? []).filter((w) => !(ran && w.code === "hasync_carrier"));
  if (warnings.length === 0 && !auto.pending) return null;
  return (
    <div className="space-y-2" data-testid="hasync-auto-details">
      {warnings.length > 0 && (
        <ul className="list-disc space-y-1 pl-5 text-sm text-slate-600" data-testid="hasync-auto-warnings">
          {warnings.map((w) => <li key={w.code}>{t(`network.warnings.${w.code}`, riskParams(t, w))}</li>)}
        </ul>
      )}
      {auto.pending && <PendingList pending={auto.pending} t={t} />}
    </div>
  );
}

export function SyncDialog({ hostId, hostName, onClose, onDone, item = "kea" }: { hostId: string; hostName: string; onClose: () => void; onDone?: () => void; item?: HaSyncItem }) {
  const { t, errorMessage } = useLanguage();
  const k = (name: string) => syncKey(item, name);      // the texts that name the service come in two wordings (Kea, DHCP relay)
  const toast = useToast();
  const approval = useApproval();
  const [plan, setPlan] = useState<HaSyncPreview | null>(null);
  const [result, setResult] = useState<HaSyncResult | null>(null);
  const [acknowledged, setAcknowledged] = useState(false);
  const [typedHost, setTypedHost] = useState("");
  const [busy, setBusy] = useState(false);
  const [asking, setAsking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // The preview is read when the dialog opens; a closed dialog drops the answer
  useEffect(() => {
    let cancelled = false;
    setBusy(true);
    Promise.resolve()
      .then(() => api.previewHaSync(hostId, item))
      .then((p) => !cancelled && setPlan(p))
      .catch((e) => !cancelled && setError(errorMessage(e, "hasync.previewFailed")))
      .finally(() => !cancelled && setBusy(false));
    return () => {
      cancelled = true;
    };
    // errorMessage changes with the language only; a language switch must not read the firewall again
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hostId, item]);

  const needsConfirm = !!plan?.requires_acknowledgement;
  const canApply = !!plan && plan.can_execute && !busy && (!needsConfirm || (acknowledged && typedHost === hostName));

  async function apply() {
    if (!plan) return;
    setBusy(true);
    setError(null);
    try {
      setAsking(true);
      // the codes of the risks on screen: the server refuses the call when it finds others when it runs
      const shown = plan.risks.map((r) => r.code);
      const out = await approval.guard(() => api.executeHaSync(hostId, item, plan.token, acknowledged, shown));
      if (out.pending) return;
      setResult(out.value);
      toast.show(t("hasync.done"), "success");
      onDone?.();
    } catch (e) {
      setError(errorMessage(e, "hasync.applyFailed"));
    } finally {
      setBusy(false);
      setAsking(false);
    }
  }

  return (
    <Modal title={t(k("title"))} onClose={() => { if (!asking) onClose(); }}>
      <div className="max-h-[70vh] space-y-4 overflow-y-auto pr-1" data-testid="hasync-dialog">
        {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
        {!plan && !error && <p className="text-sm text-slate-500">{t("common.loading")}</p>}
        {plan && !result && !plan.can_execute && (
          // Nothing can be copied from this firewall (it is not the source, or nobody receives): say why and stop. No sentence about "copying to ...", no
          // backup note, no confirmation, no apply button.
          <div className="space-y-4" data-testid="hasync-cannot">
            <p className="text-sm text-slate-700">{t("hasync.cannot", { host: hostName })}</p>
            {plan.blocks.map((b) => (
              <p key={b.code} role="alert" className="rounded-lg border border-red-300 bg-red-50 p-3 text-sm text-red-800">{blockText(t, b)}</p>
            ))}
            <div className="flex justify-end"><Button type="button" onClick={onClose}>{t("common.close")}</Button></div>
          </div>
        )}
        {plan && !result && plan.can_execute && (
          <div className="space-y-4">
            <p className="text-sm text-slate-700">{t(k("intro"), { host: hostName, partners: plan.receivers.join(", ") || "—" })}</p>
            {plan.pending && <PendingList pending={plan.pending} t={t} />}
            {plan.risks.length > 0 && (
              <div className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900">
                <p className="mb-1 flex items-center gap-2 font-medium"><AlertTriangle size={16} aria-hidden /> {t("hasync.riskTitle")}</p>
                <ul className="list-disc space-y-1 pl-5">{plan.risks.map((r) => <li key={r.code}>{t(`network.risks.${r.code}`, riskParams(t, r))}</li>)}</ul>
              </div>
            )}
            {plan.warnings.length > 0 && (
              <ul className="list-disc space-y-1 pl-5 text-sm text-slate-600">{plan.warnings.map((w) => <li key={w.code}>{t(`network.warnings.${w.code}`, riskParams(t, w))}</li>)}</ul>
            )}
            {plan.item === "dnsmasq" && <p className="text-xs text-slate-500" data-testid="hasync-range-ids">{t("hasync.dnsmasq.rangeIds")}</p>}
            <p className="text-xs text-slate-500">{t("hasync.backupNote")}</p>
            {needsConfirm && (
              <div className="space-y-2 rounded-lg border border-slate-200 p-3">
                <label className="flex items-start gap-2 text-sm">
                  <input type="checkbox" className="mt-1" checked={acknowledged} onChange={(e) => setAcknowledged(e.target.checked)} />
                  <span>{t(k("ack"), { host: hostName, partners: plan.receivers.join(", ") })}</span>
                </label>
                <FieldGroup label={t("network.change.typeHost", { host: hostName })}>
                  <Input value={typedHost} onChange={(e) => setTypedHost(e.target.value)} autoComplete="off" />
                </FieldGroup>
              </div>
            )}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
              <Button type="button" onClick={apply} disabled={!canApply} loading={busy}>{approval.requires([hostId]) ? t("approvals.requestButton") : t("hasync.apply")}</Button>
            </div>
          </div>
        )}
        {result && (
          <div className="space-y-3" data-testid="hasync-result">
            <p className="flex items-center gap-2 text-sm">
              <Badge tone={result.verified ? "success" : "warning"}>{t(result.verified ? k("verified") : k("notVerified"))}</Badge>
            </p>
            <ul className="space-y-1 text-sm text-slate-700">
              {result.receivers.map((name) => (
                <li key={name}>{t(k("partnerState"), { host: name, state: t(k(`state.${result.partner_state[name] ?? "unknown"}`)) })}</li>
              ))}
            </ul>
            {result.effect && <EffectView effect={result.effect} t={t} />}
            {!result.verified && result.partner_state && Object.values(result.partner_state).some((s) => s !== "running" && s !== "disabled") && <p className="text-sm text-amber-700">{t(k("mismatch"))}</p>}
            <RelayMismatches mismatches={result.mismatches} effect={result.effect} t={t} className="text-sm text-amber-700" />
            <div className="flex justify-end"><Button type="button" onClick={onClose}>{t("common.close")}</Button></div>
          </div>
        )}
      </div>
    </Modal>
  );
}

/** The button; it appears only for a role that may run changes (`hosts.operate`) and never while the page is read-only. */
export function HaSyncNow({ hostId, hostName, readOnly = false, onDone, item = "kea" }: { hostId: string; hostName: string; readOnly?: boolean; onDone?: () => void; item?: HaSyncItem }) {
  const { t } = useLanguage();
  const mayOperate = useHolds("hosts.operate");
  const [open, setOpen] = useState(false);
  if (readOnly || !mayOperate) return null;
  return (
    <div className="px-5 py-3" data-testid={item === "kea" ? "hasync-now" : `hasync-now-${item}`}>
      <Button type="button" variant="outline" onClick={() => setOpen(true)}>{t(syncKey(item, "button"))}</Button>
      <p className="pt-1 text-xs text-slate-500">{t(syncKey(item, "buttonHint"))}</p>
      {open && <SyncDialog hostId={hostId} hostName={hostName} item={item} onClose={() => setOpen(false)} onDone={onDone} />}
    </div>
  );
}

/** After a change that was applied on the sync source. Without the automatic sync: "the partner does not have it yet", with the button that opens the sync dialog (the right to
 *  operate is needed for it). With it on for the cluster, OPNexus has synced by itself: a green line says so (and whether it arrived); an item that was not carried over
 *  (stopped, failed, did not arrive) keeps the warning with its reason and the button. */
export function HaSyncNotice({ hostId, hostName, hints }: { hostId: string; hostName: string; hints: HaSyncHint[] | null | undefined }) {
  // Nothing to say: no hooks, no permission read (the dialogs render this on every result).
  if (!hints || hints.length === 0) return null;
  return <HaSyncNoticeBody hostId={hostId} hostName={hostName} hints={hints} />;
}

function HaSyncNoticeBody({ hostId, hostName, hints }: { hostId: string; hostName: string; hints: HaSyncHint[] }) {
  const { t } = useLanguage();
  const mayOperate = useHolds("hosts.operate");
  const [open, setOpen] = useState<HaSyncItem | null>(null);
  const done = hints.filter((h) => h.auto?.status === "applied");
  const waiting = hints.filter((h) => h.auto?.status !== "applied");
  return (
    <div className="space-y-2" data-testid="hasync-notice-wrap">
      {done.length > 0 && (
        <div className="space-y-2 rounded-lg border border-green-300 bg-green-50 p-3 text-sm text-green-900" role="status" data-testid="hasync-auto-done">
          {done.map((h) => (
            <div key={h.item} className="space-y-1" data-testid={`hasync-auto-${h.item}`}>
              <p className="flex items-center gap-2 font-medium"><CheckCircle2 size={16} aria-hidden /> {t("hasync.auto.done", { partners: h.receivers.join(", "), what: t(`hasync.what.${h.item}`) })}</p>
              {h.auto?.effect && <EffectView effect={h.auto.effect} t={t} />}
              {h.auto && <AutoDetails auto={h.auto} t={t} />}
            </div>
          ))}
        </div>
      )}
      {waiting.length > 0 && (
        <div className="space-y-2 rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900" role="status" data-testid="hasync-notice">
          <p className="flex items-center gap-2 font-medium"><AlertTriangle size={16} aria-hidden /> {t("hasync.notice.title")}</p>
          {waiting.map((h) => (
            <div key={h.item} className="space-y-2" data-testid={`hasync-notice-${h.item}`}>
              <p>{t("hasync.notice.text", { partners: h.receivers.join(", "), what: t(`hasync.what.${h.item}`) })}</p>
              {h.auto && (
                <p role="alert" className="font-medium" data-testid={`hasync-auto-problem-${h.item}`}>
                  {autoHeadline(t, h.auto)}
                </p>
              )}
              {h.auto?.effect && <EffectView effect={h.auto.effect} t={t} />}
              {h.auto?.status === "unverified" && h.auto.partner_state && Object.values(h.auto.partner_state).some((s) => s !== "running" && s !== "disabled") && (
                <p data-testid={`hasync-auto-mismatch-${h.item}`}>{t(syncKey(h.item, "mismatch"))}</p>
              )}
              <RelayMismatches mismatches={h.auto?.mismatches} effect={h.auto?.effect} t={t} />
              {h.auto && <AutoDetails auto={h.auto} t={t} />}
              {mayOperate && <Button type="button" variant="outline" onClick={() => setOpen(h.item)}>{t("hasync.syncNow")}</Button>}
            </div>
          ))}
        </div>
      )}
      {open && <SyncDialog hostId={hostId} hostName={hostName} item={open} onClose={() => setOpen(null)} />}
    </div>
  );
}

/** The line above a problem of the automatic sync. An unclear outcome of the trigger has a head of its own (it is neither "not done" nor "done"), and an unverified one
 *  needs no reason: the effect and the state of the partner below say what is missing. */
function autoHeadline(t: (key: string, params?: Record<string, string>) => string, auto: HaSyncAuto): string {
  if (auto.status === "unverified") return t("hasync.auto.unverified");
  if (auto.reason === "NETWORK_APPLY_UNCERTAIN") {
    return auto.backup_id ? `${t("hasync.auto.uncertain")} ${t("hasync.auto.uncertainBackup", { backup: auto.backup_id })}` : t("hasync.auto.uncertain");
  }
  return t("hasync.auto.notDone", { reason: autoReason(t, auto) });
}

/** Why the automatic sync did not carry the change over, in words (an error code we have no text for is shown as it is). */
function autoReason(t: (key: string, params?: Record<string, string>) => string, auto: HaSyncAuto): string {
  const code = auto.reason ?? "";
  const key = `hasync.auto.reason.${code}`;
  const text = code ? t(key) : "";
  return text && text !== key ? text : code || t("hasync.auto.reason.error");
}

/** A standing line on the DNS page and the comparison: rows wait for a sync that nobody started. One button per item (none on a read-only page or without the right to operate). */
export function HaSyncBanner({ hostId, hostName, areas, onDone, readOnly = false }: { hostId: string; hostName: string; areas: WaitingArea[]; onDone?: () => void; readOnly?: boolean }) {
  const { t } = useLanguage();
  const mayOperate = useHolds("hosts.operate");
  const [open, setOpen] = useState<HaSyncItem | null>(null);
  const overdue = areas.some((a) => a.overdue > 0);
  // The result dialog belongs to the person until they close it (F-K1): the sync itself empties the list of waiting rows, so the line of the
  // banner may go while the dialog stays. The dialog is a sibling of the line, at a fixed place, so that it is not mounted anew when the line goes.
  return (
    <>
      {areas.length > 0 && (
        <div className={`mb-4 space-y-2 rounded-lg border p-3 text-sm ${overdue ? "border-red-300 bg-red-50 text-red-900" : "border-amber-300 bg-amber-50 text-amber-900"}`} role="status" data-testid="hasync-banner">
          {areas.map((a) => (
            <div key={a.item} className="flex flex-wrap items-center justify-between gap-2" data-testid={`hasync-banner-${a.item}`}>
              <p>
                {t("hasync.banner.text", { count: String(a.count), what: t(`hasync.what.${a.item}`), partners: a.receivers.join(", "), host: hostName })}
                {a.overdue > 0 && <> {t("hasync.banner.overdue", { count: String(a.overdue) })}</>}
              </p>
              {mayOperate && !readOnly && <Button type="button" variant="outline" onClick={() => setOpen(a.item)}>{t("hasync.syncNow")}</Button>}
            </div>
          ))}
        </div>
      )}
      {open && <SyncDialog hostId={hostId} hostName={hostName} item={open} onClose={() => setOpen(null)} onDone={onDone} />}
    </>
  );
}
