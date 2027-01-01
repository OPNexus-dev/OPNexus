"use client";

import { Loading } from "@/components/ui/Loading";
import { useLanguage } from "@/components/LanguageProvider";
import { LongLines } from "@/components/LongLines";
import { LiveStateHost } from "@/lib/api";
import { reviewValue } from "@/lib/reviewValue";
import { useEffect, useRef, useState } from "react";

const DIFFERING: LiveStateHost["state"][] = ["changed", "missing", "replaced", "synced", "guarded"];
const differs = (host: LiveStateHost) => DIFFERING.includes(host.state);

/**
 * Next to a deploy preview (1.48): the preview shows the stored state, this shows what the firewalls hold now. A separate, read-only call;
 * it never blocks the button. It says for each firewall that differs whether a roll-out writes there and what the automatic revert restores.
 * `onChange` tells the review whether some firewall differs, so it does not say "everything matches" at the same time; `onCompared` whether
 * EVERY target was compared, so it does not say "not a live comparison" at the same time.
 */
export function LiveStateHint({ check, checkKey, kind, guarded = false, onChange, onCompared }: {
  check: () => Promise<LiveStateHost[]>; checkKey: string; kind: "rule" | "hierarchy" | "alias";
  /** The dialog offers "Deploy guarded" too: the sentence about the revert is about the other way. */
  guarded?: boolean; onChange?: (differs: boolean) => void; onCompared?: (compared: boolean) => void;
}) {
  const { t } = useLanguage();
  const [data, setData] = useState<LiveStateHost[] | null | undefined>(undefined);
  const checkRef = useRef(check);
  checkRef.current = check;
  useEffect(() => {
    let active = true;
    setData(undefined);
    (async () => {
      try { const rows = await checkRef.current(); if (active) setData(Array.isArray(rows) ? rows : null); }
      catch { if (active) setData(null); }
    })();
    return () => { active = false; };
  }, [checkKey]);
  const found = !!data && data.some(differs);
  useEffect(() => { onChange?.(found); }, [found, onChange]);
  const compared = !!data && data.length > 0 && data.every((h) => h.state !== "unreadable" && h.state !== "not_compared");
  useEffect(() => { onCompared?.(compared); }, [compared, onCompared]);

  if (data === undefined) return <Loading className="py-1">{t("liveState.checking")}</Loading>;
  if (data === null) return <p className="rounded-lg bg-slate-50 p-2 text-xs text-slate-600">{t("liveState.failed")}</p>;
  if (data.length === 0) return null;

  const names = (hosts: LiveStateHost[]) => hosts.map((h) => h.host_name).join(", ");
  const unreadable = data.filter((h) => h.state === "unreadable");
  const changed = data.filter(differs);
  const same = data.filter((h) => h.state === "same");
  const notCompared = data.filter((h) => h.state === "not_compared");
  const label = (field: string) => {
    for (const key of [`liveState.fields.${field}`, `fields.${field}`]) if (t(key) !== key) return t(key);
    return field;
  };
  const value = (field: string, v: unknown) => reviewValue(t, field, v, v === null || v === undefined || v === "" ? "—" : String(v));

  function consequence(h: LiveStateHost): string[] {
    const missing = h.state === "missing";
    const overwritable = h.changes.some((c) => !c.kept);
    if (h.state === "guarded") return h.locked ? ["lockedWrites"] : [];
    if (h.writes === null) return [];
    if (h.state === "synced") return [h.writes ? "syncedWrites" : "writesNothing"];
    if (!h.writes) {
      // only settings OPNexus never sends differ: the "kept" line says it all
      if (!missing && h.state !== "replaced" && !overwritable) return [];
      return ["writesNothing", missing ? "staysMissing" : "staysChanged"];
    }
    if (h.state === "replaced") return ["refused"];
    if (!missing && !overwritable) return [];
    const revert = h.revert === "firewall" ? "revertFirewall" : h.revert === "delete" ? "revertDelete" : missing ? "revertOpnexusMissing" : "revertOpnexus";
    // a guarded deploy would "set" the rule, which the firewall refuses when it is not there: only the normal way creates it again
    const first = !missing ? "overwrites" : guarded ? "createsAgainNormalOnly" : "createsAgain";
    return [first, ...(missing && kind === "rule" ? ["checkPosition"] : []), revert, ...(guarded && !missing ? ["normalDeployOnly"] : [])];
  }

  return <div className="space-y-2" data-testid="live-state">
    {changed.map((h) => {
      const kept = h.changes.filter((c) => c.kept);
      const lines = consequence(h);
      return <div key={h.host_id} role="alert" className="space-y-2 rounded-xl border border-flame-200 bg-flame-50 p-3 text-sm text-flame-800">
        <p className="font-medium">{t(`liveState.${h.state}`, { host: h.host_name })}</p>
        {h.changes.length > 0 && <table className="w-full table-fixed text-left text-xs">
          <thead><tr><th className="w-1/3 font-medium">{t("liveState.colField")}</th><th className="font-medium">{t("liveState.colStored")}</th><th className="font-medium">{t("liveState.colLive")}</th></tr></thead>
          <tbody>{h.changes.map((c) => <tr key={c.field} className="border-t border-flame-200 align-top">
            <td className="break-words py-1 pr-2">{label(c.field)}</td>
            <td className="pr-2"><LongLines className="whitespace-pre-wrap break-words" text={value(c.field, c.stored)} /></td>
            <td><LongLines className="whitespace-pre-wrap break-words" text={value(c.field, c.live)} />
              {c.field === "content" && c.stored === c.live && <p className="italic">{t("liveState.masked")}</p>}</td>
          </tr>)}</tbody>
        </table>}
        {kept.length > 0 && <p>{t("liveState.kept", { fields: kept.map((c) => label(c.field)).join(", ") })}</p>}
        {lines.length > 0 && <p>{lines.map((line) => t(`liveState.${line}`)).join(" ")}</p>}
      </div>;
    })}
    {unreadable.length > 0 && <p className="rounded-lg bg-slate-50 p-2 text-xs text-slate-600">{t("liveState.unreadable", { hosts: names(unreadable) })}</p>}
    {changed.length === 0 && unreadable.length === 0 && same.length > 0 && <p className="text-xs text-slate-500">{t("liveState.same", { hosts: names(same) })}</p>}
    {notCompared.length > 0 && <p className="text-xs text-slate-500">{t("liveState.notCompared", { hosts: names(notCompared) })}</p>}
  </div>;
}
