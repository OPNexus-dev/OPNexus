"use client";

import { AlertTriangle, CheckCircle2, Clock, RotateCcw, XCircle } from "lucide-react";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { FwDeployment, FwWorkflowState, STATE_TONE, statusTone } from "@/lib/fwAccounts";

/** The state of a central account or group (what OPNexus rolled out last); text and colour. */
export function FwStateBadge({ state }: { state: FwWorkflowState }) {
  const { t } = useLanguage();
  return <Badge tone={STATE_TONE[state]} title={t("accounts.state.tooltip")}>{t(`accounts.state.${state}`)}</Badge>;
}

function StatusIcon({ status }: { status: string }) {
  switch (status) {
    case "success": return <CheckCircle2 size={13} aria-hidden="true" />;
    case "pending": return <Clock size={13} aria-hidden="true" />;
    case "reverted": return <RotateCcw size={13} aria-hidden="true" />;
    case "error":
    case "revert_failed": return <AlertTriangle size={13} aria-hidden="true" />;
    default: return <XCircle size={13} aria-hidden="true" />;
  }
}

/** One chip per firewall that holds the object: name, status as a word (never colour alone). */
export function FwHostChips({ deployments }: { deployments: readonly FwDeployment[] }) {
  const { t } = useLanguage();
  const statusText = (status: string) => (t(`accounts.status.${status}`) === `accounts.status.${status}` ? status : t(`accounts.status.${status}`));
  if (deployments.length === 0) return <span className="text-xs text-slate-400">{t("accounts.list.notRolledOut")}</span>;
  return (
    <ul className="flex flex-wrap gap-1.5">
      {deployments.map((d) => {
        const drifted = d.status === "success" && (d.drift_fields ?? []).length > 0;       // changed by hand on the firewall, as the last reading found it
        return (
          <li key={d.host_id}>
            <Badge tone={drifted ? "warning" : statusTone(d.status)} title={drifted ? t("accounts.rollout.driftInfo") : undefined}>
              {drifted ? <AlertTriangle size={13} aria-hidden="true" /> : <StatusIcon status={d.status} />}
              <span className="break-all">{d.host_name}</span>
              <span className="font-normal">{drifted ? t("accounts.status.drift") : statusText(d.status)}</span>
            </Badge>
          </li>
        );
      })}
    </ul>
  );
}
