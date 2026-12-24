"use client";

// Stage 2 of the move from ISC to Kea (1.44 Phase 2, P2-20): create the Kea objects of ONE interface from the report. The server plans (it only reads: ISC
// configuration, Kea objects and settings) and answers the rows of a batch change, or the prerequisites that are open; the rows go to the batch dialog of P2-06
// (preview, risks, approval duty, one backup, taking back on a failure, one Kea apply) with `source: "migration"`. This card writes nothing itself and never
// switches a service: the checklist below it is a list of steps for a person.
// The rows hold option values and, with `hosts.leases`, MAC addresses and names: they live in component state only (no storage, no URL, no log).
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Select } from "@/components/ui/Field";
import { api } from "@/lib/api";
import {
  MigrationBatchAnswer, MigrationChoice, MigrationInterface, MigrationReport, OverrideKind, canPlan, overrideApplies, overrideFields, planIsStale, selectionFor,
  skipReasonKey, skippedByReason,
} from "@/lib/dhcpMigration";
import { NETWORK_CHANGED_EVENT } from "@/lib/events";
import type { BatchRequest } from "@/lib/networkBatch";
import { Wand2 } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { NetworkBatchModal } from "./NetworkBatchModal";

interface Props {
  hostId: string;
  hostName: string;
  report: MigrationReport;
  /** Called after a batch was applied: the page reads the report again (the objects are on the firewall now, the report says "already there"). */
  onApplied: () => void;
}

export function MigrationBatchCard({ hostId, hostName, report, onApplied }: Props) {
  const { t, errorMessage } = useLanguage();
  const candidates = useMemo(() => report.interfaces.filter(canPlan), [report]);
  const [key, setKey] = useState(candidates[0]?.key ?? "");
  const [choice, setChoice] = useState<MigrationChoice>({ subnet: true, reservations: true });
  const [enableKea, setEnableKea] = useState(false);       // 1.45 K2: the last row of the batch switches Kea on
  // 1.45 H5 (a): the address the clients of a network get as DNS server and router, per interface ("" = the interface address)
  const [picks, setPicks] = useState<Record<string, { dns: string; gateway: string }>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // The answer belongs to the firewall and the interface it was made for; both are in the key, so a switch drops it.
  const [planned, setPlanned] = useState<{ host: string; at: number; answer: MigrationBatchAnswer } | null>(null);
  // The batch the dialog was opened with, frozen at the click: after the apply the plan is dropped, but the result view of the dialog (unconfirmed rows,
  // sync notice, undo) must stay up. Only the dialog's own close ends it (RV15a H2).
  const [applying, setApplying] = useState<BatchRequest | null>(null);
  const appliedInDialog = useRef(false);
  // After an apply the plan is gone (what it planned exists now, and the report is read again); only what is left to do is kept.
  const [applied, setApplied] = useState<{ remaining: number; verified: boolean } | null>(null);
  const [now, setNow] = useState(() => Date.now());

  const iface: MigrationInterface | undefined = candidates.find((i) => i.key === key) ?? candidates[0];
  const answer = planned && planned.host === hostId && planned.answer.interface === iface?.key ? planned.answer : null;
  const plan = answer?.plan ?? null;
  const pick = (iface && picks[iface.key]) || { dns: "", gateway: "" };
  const stale = planned !== null && answer !== null && planIsStale(planned.at, answer.valid_for_s, now);

  // the age of the plan is judged against the clock, which ticks only while there is a plan
  useEffect(() => {
    if (!answer || !planned) return;
    const id = window.setTimeout(() => setNow(Date.now()), Math.max(1000, answer.valid_for_s * 1000 - (Date.now() - planned.at) + 50));
    return () => window.clearTimeout(id);
  }, [answer, planned]);

  if (!iface) return <p className="px-5 py-4 text-sm text-slate-600" data-testid="migration-batch-none">{t("dhcp.migration.batch.nothing")}</p>;

  async function prepare() {
    if (!iface) return;
    setBusy(true);
    setError(null);
    setApplied(null);
    try {
      const got = await api.planMigrationBatch(hostId, { interface: iface.key, selected: selectionFor(iface, { ...choice, reservations: choice.reservations && !report.details_hidden }), report_fingerprint: report.fingerprint, ...overrideFields(iface, pick.dns, pick.gateway), ...(enableKea ? { enable_kea: true } : {}) });
      setPlanned({ host: hostId, at: Date.now(), answer: got });
      setNow(Date.now());
    } catch (e) {
      setPlanned(null);
      setError(errorMessage(e, "dhcp.migration.batch.failed"));
    } finally {
      setBusy(false);
    }
  }

  const request: BatchRequest | null = plan && plan.items.length > 0
    ? { items: plan.items, source: "migration", planned_at: answer?.planned_at, label: t("dhcp.migration.batch.label", { interface: iface.key, rows: String(plan.items.length) }).slice(0, 120) }
    : null;
  const statusText = answer && answer.isc_status !== "ok" ? t(`dhcp.migration.status.${answer.isc_status}`) : null;

  return (
    <Card className="mb-4 print:hidden" data-testid="migration-batch">
      <h2 className="border-b border-slate-200 px-5 py-3 text-sm font-semibold text-slate-700">{t("dhcp.migration.batch.title")}</h2>
      <div className="space-y-3 px-5 py-3 text-sm text-slate-700">
        <p className="text-xs text-slate-500">{t("dhcp.migration.batch.info")}</p>
        <div className="flex flex-wrap items-end gap-4">
          <div className="min-w-[14rem]">
            <label htmlFor="migration-batch-if" className="mb-1 block text-sm font-medium text-slate-700">{t("dhcp.migration.batch.interface")}</label>
            <Select id="migration-batch-if" value={iface.key} onChange={(e) => setKey(e.target.value)}>
              {candidates.map((i) => <option key={i.key} value={i.key}>{i.label || i.key} · {i.network}</option>)}
            </Select>
          </div>
        </div>
        {(["dns", "gateway"] as OverrideKind[]).filter((kind) => choice.subnet && overrideApplies(iface, kind)).map((kind) => (
          <div key={kind} className="min-w-[14rem]" data-testid={`migration-vip-${kind}`}>
            <label htmlFor={`migration-vip-${kind}-select`} className="mb-1 block text-sm font-medium text-slate-700">{t(`dhcp.migration.vip.${kind}`)}</label>
            <Select id={`migration-vip-${kind}-select`} value={pick[kind]} onChange={(e) => { setPicks({ ...picks, [iface.key]: { ...pick, [kind]: e.target.value } }); setPlanned(null); }}>
              <option value="">{t("dhcp.migration.vip.interfaceAddress", { address: iface.address })}</option>
              {iface.vips.map((v) => (
                <option key={v.address} value={v.address}>{t("dhcp.migration.vip.option", { address: v.address, mode: t(`dhcp.migration.vip.mode.${v.mode}`), vhid: v.vhid || "-" })}</option>
              ))}
            </Select>
          </div>
        ))}
        {choice.subnet && (overrideApplies(iface, "dns") || overrideApplies(iface, "gateway")) && <p className="text-xs text-slate-500" data-testid="migration-vip-hint">{t("dhcp.migration.vip.hint")}</p>}
        <fieldset className="space-y-1" data-testid="migration-batch-choice">
          <label className="flex items-center gap-2"><input type="checkbox" checked={choice.subnet} onChange={(e) => setChoice({ ...choice, subnet: e.target.checked })} />{t("dhcp.migration.batch.groupSubnet")}</label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={choice.reservations && !report.details_hidden} disabled={report.details_hidden} onChange={(e) => setChoice({ ...choice, reservations: e.target.checked })} />
            {t("dhcp.migration.batch.groupReservations")}
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={enableKea} onChange={(e) => { setEnableKea(e.target.checked); setPlanned(null); }} data-testid="migration-batch-enable-kea" />
            {t("dhcp.migration.batch.enableKea")}
          </label>
          {enableKea && <p className="pl-6 text-xs text-slate-500">{t("dhcp.migration.batch.enableKeaHint")}</p>}
          {report.details_hidden && <p className="pl-6 text-xs text-slate-500" data-testid="migration-batch-hidden">{t("dhcp.migration.batch.reservationsHidden")}</p>}
        </fieldset>
        <div className="flex flex-wrap items-center gap-2">
          <Button onClick={() => void prepare()} disabled={busy || (!choice.subnet && !(choice.reservations && !report.details_hidden))} data-testid="migration-batch-prepare">
            <Wand2 size={16} />{busy ? t("dhcp.migration.batch.preparing") : t("dhcp.migration.batch.prepare")}
          </Button>
        </div>
        {applied && (
          <div className="space-y-1" role="status" data-testid="migration-batch-done">
            <p className={applied.verified ? "text-green-700" : "text-amber-700"}>
              {!applied.verified ? t("dhcp.migration.batch.doneUnverified") : applied.remaining > 0 ? t("dhcp.migration.batch.doneMore", { n: String(applied.remaining) }) : t("dhcp.migration.batch.done")}
            </p>
            <p className="text-xs text-slate-600" data-testid="migration-batch-undo">{t("dhcp.migration.batch.undo")}</p>
          </div>
        )}
        {error && <p role="alert" className="text-red-600" data-testid="migration-batch-error">{error}</p>}
        {statusText && <p className="text-slate-600" data-testid="migration-batch-status">{statusText}</p>}
        {answer && answer.blocks.length > 0 && (
          <div className="rounded-lg border border-red-300 bg-red-50 p-3 text-red-800" role="alert" data-testid="migration-batch-blocks">
            <p className="mb-1 font-medium">{t("dhcp.migration.batch.blocked")}</p>
            <ul className="list-disc space-y-1 pl-5">
              {answer.blocks.map((b) => (
                <li key={b.code} data-testid={`migration-batch-block-${b.code}`}>{t(`dhcp.migration.block.${b.code}`, Object.fromEntries(Object.entries(b.params).map(([k, v]) => [k, String(v)])))}</li>
              ))}
            </ul>
          </div>
        )}
        {plan && (
          <div className="space-y-2" data-testid="migration-batch-plan">
            <div className="flex flex-wrap items-center gap-2">
              {Object.entries(plan.counts).map(([kind, n]) => <Badge key={kind} tone="info">{n} {t(`dhcp.migration.batch.kind.${kind}`)}</Badge>)}
              {plan.already_present > 0 && <Badge tone="neutral" data-testid="migration-batch-present">{t("dhcp.migration.batch.alreadyPresent", { n: String(plan.already_present) })}</Badge>}
            </div>
            {plan.items.length === 0 && <p data-testid="migration-batch-empty">{t("dhcp.migration.batch.empty")}</p>}
            {plan.remaining > 0 && <p className="text-amber-700" data-testid="migration-batch-remaining">{t("dhcp.migration.batch.remaining", { n: String(plan.remaining) })}</p>}
            {plan.unknown_selected > 0 && <p className="text-amber-700" data-testid="migration-batch-unknown">{t("dhcp.migration.batch.unknownSelected", { n: String(plan.unknown_selected) })}</p>}
            {plan.notes.map((code) => <p key={code} className="text-slate-600" data-testid={`migration-batch-note-${code}`}>{t(`dhcp.migration.batch.note.${code}`)}</p>)}
            {plan.skipped_total > 0 && (
              <details data-testid="migration-batch-skipped">
                <summary className="cursor-pointer text-slate-700">{t("dhcp.migration.batch.skipped", { n: String(plan.skipped_total) })}</summary>
                <ul className="mt-1 list-disc space-y-0.5 pl-5 text-xs text-slate-600">
                  {skippedByReason(plan).map(([reason, n]) => <li key={reason}><span className="font-mono">{n}×</span> {t(skipReasonKey(reason))}</li>)}
                </ul>
              </details>
            )}
            {stale && <p className="text-amber-700" role="status" data-testid="migration-batch-stale">{t("dhcp.migration.batch.stale")}</p>}
            {request && (
              <Button onClick={() => setApplying(request)} disabled={stale} data-testid="migration-batch-apply">{t("dhcp.migration.batch.apply", { n: String(plan.items.length) })}</Button>
            )}
          </div>
        )}
      </div>
      {applying && (
        <NetworkBatchModal
          hostId={hostId} hostName={hostName} request={applying}
          onClose={() => {
            setApplying(null);
            // The page reads the report again only now: with nothing left to plan this card turns into a note, which would take the open result view with it.
            if (appliedInDialog.current) { appliedInDialog.current = false; onApplied(); }
          }}
          onDone={(result) => {
            appliedInDialog.current = true;
            setApplied({ remaining: plan?.remaining ?? 0, verified: result?.verified !== false });
            setPlanned(null);
            window.dispatchEvent(new Event(NETWORK_CHANGED_EVENT));
          }}
        />
      )}
    </Card>
  );
}
