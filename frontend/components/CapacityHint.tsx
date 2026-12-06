"use client";

import { CapacityCheck, CapacityRisk } from "@/lib/api";
import { useLanguage } from "@/components/LanguageProvider";
import { useEffect, useRef, useState } from "react";

/** What the rollout button needs to know: only a sure overflow ("exceeds") keeps it off; the server refuses it too and has no override. */
export type CapacityState = { risk: CapacityRisk };
export const NO_CAPACITY: CapacityState = { risk: "none" };
export const capacityBlocks = (state: CapacityState) => state.risk === "exceeds";

type HostRow = CapacityCheck["hosts"][number];

/**
 * Read-only check next to an alias preview (R19): do the tables of the target firewalls still have room for it? Quiet while there
 * is plenty of room (nothing is shown at all), a note with the numbers from the warning share on, a red notice when the firewall would
 * surely not load the table (the rollout is off then). A firewall that cannot be read gets one grey sentence, never a blocker.
 * ``check`` asks the server, ``checkKey`` says when to ask again.
 */
export function CapacityHint({ check, checkKey, onChange }: {
  check: () => Promise<CapacityCheck>; checkKey: string; onChange?: (state: CapacityState) => void;
}) {
  const { t, locale } = useLanguage();
  const [data, setData] = useState<CapacityCheck | null | undefined>(undefined);
  const checkRef = useRef(check);
  checkRef.current = check;

  useEffect(() => {
    let active = true;
    setData(undefined);
    // A failing or missing check must never break the preview: it just stays quiet.
    Promise.resolve().then(() => checkRef.current()).then((d) => { if (active) setData(d); }).catch(() => { if (active) setData(null); });
    return () => { active = false; };
  }, [checkKey]);

  const risk: CapacityRisk = data?.risk ?? "none";
  useEffect(() => { onChange?.({ risk }); }, [risk, onChange]);

  if (!data) return null;
  const number = (n: number | null) => (n ?? 0).toLocaleString(locale);
  const percent = (h: HostRow) => (Math.round((((h.after_estimate ?? h.after_min) ?? 0) * 1000) / (h.limit || 1)) / 10).toLocaleString(locale);
  const sure = data.hosts.filter((h) => h.risk === "exceeds");
  const tight = data.hosts.filter((h) => h.risk === "tight");
  const unclear = data.hosts.filter((h) => h.risk === "unknown");
  const unreadable = data.hosts.filter((h) => h.status === "unavailable");
  if (!sure.length && !tight.length && !unclear.length && !unreadable.length) return null;

  return (
    <div className="space-y-2" data-testid="capacity-hint">
      {sure.length > 0 && (
        <div className="space-y-1 rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-800" role="alert">
          {sure.map((h) => <p key={h.host_id}>{t("aliases.capacity.exceeds", { host: h.host_name, after: number(h.after_min), limit: number(h.limit) })}</p>)}
          <p className="font-medium">{t("aliases.capacity.noOverride")}</p>
        </div>
      )}
      {tight.length > 0 && (
        <div className="space-y-1 rounded-lg bg-flame-50 p-3 text-sm text-flame-800" role="status">
          {tight.map((h) => (
            <p key={h.host_id}>
              {t("aliases.capacity.tight", { host: h.host_name, after: number(h.after_estimate ?? h.after_min), limit: number(h.limit), percent: percent(h), now: number(h.used) })}
            </p>
          ))}
        </div>
      )}
      {unclear.length > 0 && (
        <p className="rounded-lg bg-slate-50 p-2 text-xs text-slate-600" role="status">
          {unclear.map((h) => t("aliases.capacity.unknown", { host: h.host_name, min: number(h.after_min), limit: number(h.limit) })).join(" ")}
        </p>
      )}
      {unreadable.length > 0 && (
        <p className="rounded-lg bg-slate-50 p-2 text-xs text-slate-600" role="status">
          {unreadable.map((h) => t("aliases.capacity.unavailable", { host: h.host_name, reason: t(`aliases.capacity.reason.${h.reason ?? "unreadable"}`) })).join(" ")}
        </p>
      )}
    </div>
  );
}
