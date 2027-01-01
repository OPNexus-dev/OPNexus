"use client";

import { api, ManagementRisk, RuleManagementCheck } from "@/lib/api";
import { Loading } from "@/components/ui/Loading";
import { useLanguage } from "@/components/LanguageProvider";
import { useEffect, useRef, useState } from "react";

/** What the person asked for: ``risk`` is what the check found, ``required`` that the tick must be set before the button works. */
export type ManagementGuardState = { risk: ManagementRisk; acknowledged: boolean; required: boolean };
export const NO_GUARD: ManagementGuardState = { risk: "none", acknowledged: false, required: false };
/** The button stays off until this is false. */
export const guardPending = (guard: ManagementGuardState) => guard.required && !guard.acknowledged;
/** Whether the request carries the acknowledgement up front (the person ticked the box the hint asked for). */
export const guardAcknowledged = (guard: ManagementGuardState) => guard.required && guard.acknowledged;

/** Which kind of change the hint is about; the texts differ (a rule blocks, a VPN carries the way in, a removal cannot be undone). */
export type GuardKind = "rule" | "alias" | "nat" | "vpn" | "removal" | "move" | "reassert" | "blueprint";
const SUFFIX: Record<GuardKind, string> = { rule: "", alias: "Alias", nat: "Nat", vpn: "Vpn", removal: "Removal", move: "Move", reassert: "Reassert", blueprint: "Blueprint" };

/**
 * Read-only check next to a preview (and in front of a removal): would the change block the way OPNexus (or a management source)
 * reaches the firewall? The automatic revert runs in OPNexus and needs that way. A sure finding asks for an explicit acknowledgement
 * (the server refuses the change without it); "unknown" is shown as a note. With ``strict`` (a change without a way back: a VPN,
 * deleting) "unknown" asks for the tick too; the server only insists where the design says so, the tick is the person's own.
 * A firewall that cannot be read shows nothing. The check is the rule's check by default (``ruleId``, or ``ruleIds`` for several
 * rules deployed one after the other); every other path gives its own ``check`` and a ``checkKey`` that says when to ask again.
 */
export function ManagementGuardHint({ ruleId, ruleIds, check, checkKey, kind = "rule", strict = false, compact = false, scope, onChange }: {
  ruleId?: string; ruleIds?: string[]; check?: () => Promise<RuleManagementCheck>; checkKey?: string; kind?: GuardKind; strict?: boolean;
  compact?: boolean; onChange?: (state: ManagementGuardState) => void;
  /** Said above a finding where the dialog offers a second way the finding is not about. */
  scope?: string;
}) {
  const { t } = useLanguage();
  const [data, setData] = useState<RuleManagementCheck | null | undefined>(undefined);
  const [acknowledged, setAcknowledged] = useState(false);
  const checkRef = useRef(check);
  checkRef.current = check;

  const together = ruleIds !== undefined;
  const key = check ? `check:${checkKey ?? ""}` : together ? ruleIds.join(",") : ruleId ?? "";
  useEffect(() => {
    let active = true;
    setData(undefined); setAcknowledged(false);
    const own = checkRef.current;
    const ask = own ? own() : together ? api.bulkManagementCheck(key ? key.split(",") : []) : api.ruleManagementCheck(key);
    ask.then((d) => { if (active) setData(d); }).catch(() => { if (active) setData(null); });
    return () => { active = false; };
  }, [key, together]);

  const risk: ManagementRisk = data?.risk ?? "none";
  const required = risk === "blocks" || (strict && risk === "unknown");
  useEffect(() => { onChange?.({ risk, acknowledged, required }); }, [risk, acknowledged, required, onChange]);

  const word = (name: string) => t(`rules.management.${name}${SUFFIX[kind]}`);
  if (data === undefined) return compact ? null : <Loading className="py-2">{t("rules.management.checking")}</Loading>;
  if (!data || data.risk === "none") return null;

  if (data.risk === "unknown" && !required) {
    return <p className="rounded-lg bg-slate-50 p-2 text-xs text-slate-600" aria-live="polite">{scope && <span className="block font-medium">{scope}</span>}{word("unknown")}</p>;
  }
  const hosts = data.hosts.filter((h) => (data.risk === "blocks" ? h.risk === "blocks" : h.risk !== "none"));
  const who = (h: RuleManagementCheck["hosts"][number]) => {
    const kinds = new Set(h.findings.filter((f) => f.sure).map((f) => f.who));
    return t(kinds.has("opnexus") && kinds.has("admin") ? "rules.management.whoBoth" : kinds.has("admin") ? "rules.management.whoAdmin" : "rules.management.whoOpnexus");
  };
  return (
    <div className="space-y-2 rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-800" role="alert">
      {scope && <p className="font-medium">{scope}</p>}
      {data.risk === "unknown"
        ? <p>{word("unknown")}</p>
        : hosts.map((h) => <p key={h.host_id}>{t(together ? "rules.management.blocksTogether" : `rules.management.blocks${SUFFIX[kind]}`, { host: h.host_name, who: who(h) })}</p>)}
      <label className="flex items-start gap-2 font-medium">
        <input type="checkbox" className="mt-1" checked={acknowledged} onChange={(e) => setAcknowledged(e.target.checked)} />
        <span>{word("acknowledge")}</span>
      </label>
    </div>
  );
}
