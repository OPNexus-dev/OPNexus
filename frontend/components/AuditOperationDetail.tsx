"use client";

import { useEffect, useState } from "react";
import { api, AuditEvent, AuditOperation } from "@/lib/api";
import { AuditDetail } from "@/components/AuditDetail";
import { NetworkChangeModal } from "@/components/NetworkChangeModal";
import { NetworkBatchModal } from "@/components/network/NetworkBatchModal";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { useLanguage } from "@/components/LanguageProvider";
import { auditLabel, auditTone } from "@/lib/audit";
import { NetworkUndoPlan, undoChangeOf, undoOffered, undoRefusalText } from "@/lib/networkUndo";
import { useHolds } from "@/lib/usePermissions";

/** The steps of one operation in the order they happened, loaded when the row is opened. A step that carries data shows what it changed. */
export function AuditOperationDetail({ operation }: { operation: AuditOperation }) {
  const { t, ts, locale, errorMessage } = useLanguage();
  const [steps, setSteps] = useState<AuditEvent[] | null>(null);
  const [error, setError] = useState("");
  // Undo of a DNS/DHCP change (P2-21): the button only for whoever may prepare changes; the server works the counter-change out and checks it.
  const mayPrepare = useHolds("hosts.prepare");
  const mayRead = useHolds("audit.read");           // the route answers with stored history values
  const [asking, setAsking] = useState<string | null>(null);
  const [undoError, setUndoError] = useState<{ step: string; text: string } | null>(null);
  const [undoing, setUndoing] = useState<{ plan: NetworkUndoPlan; when: string } | null>(null);
  const [round, setRound] = useState(0);

  useEffect(() => {
    let active = true;
    api.audit({ correlation_id: operation.correlation_id, limit: 200 })
      .then((page) => { if (active) setSteps([...page.items].reverse()); })
      .catch((e) => { if (active) setError(errorMessage(e)); });
    return () => { active = false; };
  }, [operation.correlation_id, errorMessage, round]);

  async function askUndo(step: AuditEvent) {
    if (!step.host_id) return;
    setAsking(step.id);
    setUndoError(null);
    try {
      setUndoing({ plan: await api.getNetworkUndoPlan(step.host_id, step.id), when: new Date(step.created_at).toLocaleString(locale) });
    } catch (e) {
      setUndoError({ step: step.id, text: undoRefusalText(t, e) ?? errorMessage(e, "network.undo.failed") });
    } finally {
      setAsking(null);
    }
  }

  // The line above the dialog: which change this takes back, that the check was made when the plan was asked for (the preview below shows the real
  // change), and, when the history recorded it, what a delete cannot bring back.
  const bannerOf = (plan: NetworkUndoPlan, key: string, when: string) =>
    [t(key, { when }), t("network.undo.planTime"), plan.lossy ? t("network.change.undoAliases") : ""].filter(Boolean).join(" ");

  const status = (value: string, kind: string) => auditLabel(t, "status", value, kind);
  if (error) return <p role="alert" className="text-sm text-red-600">{error}</p>;
  if (!steps) return <p className="text-sm text-slate-500">{t("audit.loadingSteps")}</p>;

  return (
    <div className="space-y-2">
      <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500">{t("audit.stepsHeading")}</h3>
      <ol className="space-y-2">
        {steps.map((step) => {
          const hasData = Object.keys(step.details ?? {}).length > 0;
          return (
            <li key={step.id} className="rounded-lg border border-slate-100 bg-white px-3 py-2 text-sm">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <span className="tabular-nums text-slate-500">{new Date(step.created_at).toLocaleTimeString(locale)}</span>
                <Badge tone={auditTone(step.status)}>{status(step.status, step.kind)}</Badge>
                {step.host_name && <span className="text-slate-700">{step.host_name}</span>}
                {step.message && !/^HTTP \d+$/.test(step.message) && <span className="min-w-0 [overflow-wrap:anywhere] text-slate-600">{ts(step.message)}</span>}
              </div>
              {hasData && <AuditDetail event={step} />}
              {step.undone_at && undoOffered(step) && <p className="mt-2" data-testid={`audit-undone-${step.id}`}><Badge tone="neutral">{t("network.undo.undoneOn", { when: new Date(step.undone_at).toLocaleString(locale) })}</Badge></p>}
              {mayPrepare && !step.undone_at && mayRead && undoOffered(step) && (
                <div className="mt-2 space-y-1" onClick={(e) => e.stopPropagation()}>
                  <Button type="button" variant="outline" loading={asking === step.id} disabled={asking !== null} onClick={() => void askUndo(step)} data-testid={`audit-undo-${step.id}`}>
                    {t("network.undo.button")}
                  </Button>
                  {undoError?.step === step.id && <p role="alert" className="text-sm text-red-600" data-testid="audit-undo-error">{undoError.text}</p>}
                </div>
              )}
            </li>
          );
        })}
      </ol>
      {undoing && undoing.plan.source === "single" && (
        <NetworkChangeModal
          hostId={undoing.plan.host_id}
          hostName={undoing.plan.host_name}
          kind={undoing.plan.items[0].kind}
          action={undoing.plan.items[0].action}
          uuid={undoing.plan.items[0].uuid ?? undefined}
          undoStart={{ change: undoChangeOf(undoing.plan.items[0]), banner: bannerOf(undoing.plan, "network.undo.banner", undoing.when), eventId: undoing.plan.event_id }}
          onClose={() => setUndoing(null)}
          onDone={() => setRound((n) => n + 1)}
        />
      )}
      {undoing && undoing.plan.source === "batch" && (
        <NetworkBatchModal
          hostId={undoing.plan.host_id}
          hostName={undoing.plan.host_name}
          request={{ items: undoing.plan.items, source: "undo", undo_of: undoing.plan.event_id, label: t("network.batch.undoLabel", { label: undoing.plan.label || undoing.when }).slice(0, 120) }}
          banner={bannerOf(undoing.plan, "network.undo.batchBanner", undoing.when)}
          onClose={() => setUndoing(null)}
          onDone={() => setRound((n) => n + 1)}
        />
      )}
    </div>
  );
}
