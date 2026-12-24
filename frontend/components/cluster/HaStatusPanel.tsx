"use client";

import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Info, ShieldAlert, ShieldCheck } from "lucide-react";
import { useLanguage } from "@/components/LanguageProvider";
import { ScrollRow } from "@/components/ui/ScrollRow";
import { api, ClusterHa } from "@/lib/api";

/** Read-only state of the firewalls' own HA (pfsync, CARP, config sync) of one cluster, with the findings of the readiness check (1.47 A-10). */
export function HaStatusPanel({ clusterName }: { clusterName: string }) {
  const { t, errorMessage } = useLanguage();
  const [ha, setHa] = useState<ClusterHa | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    api.clusterHa(clusterName).then((data) => { if (active) setHa(data); })
      .catch((e) => { if (active) setError(errorMessage(e, "cluster.ha.haFailed")); });
    return () => { active = false; };
  }, [clusterName, errorMessage]);

  if (error) return <p className="mt-3 text-sm text-red-600">{error}</p>;
  if (ha === null) return null;

  const stateClass =
    ha.state === "configured" ? "bg-emerald-100 text-emerald-700"
      : ha.state === "partial" ? "bg-flame-100 text-flame-700"
      : "bg-slate-100 text-slate-600";
  const icon = (level: string) =>
    level === "ok" ? <CheckCircle2 size={14} className="mt-0.5 shrink-0 text-emerald-600" />
      : level === "block" ? <ShieldAlert size={14} className="mt-0.5 shrink-0 text-red-600" />
      : level === "warn" ? <AlertTriangle size={14} className="mt-0.5 shrink-0 text-flame-600" />
      : <Info size={14} className="mt-0.5 shrink-0 text-slate-400" />;

  return (
    <details className="mt-3 rounded-xl border border-slate-200 bg-white p-3 text-sm" open={ha.state !== "configured"}>
      <summary className="flex cursor-pointer flex-wrap items-center gap-2 font-medium text-slate-700">
        <ShieldCheck size={14} /> {t("cluster.ha.haTitle")}
        <span className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${stateClass}`}>
          {t(`cluster.ha.haState.${ha.state}`)}
        </span>
        {ha.state !== "configured" && (
          <span className="text-xs font-normal text-slate-500">
            {ha.ready_for_setup ? t("cluster.ha.haReady") : t("cluster.ha.haNotReady")}
          </span>
        )}
      </summary>
      <div className="mt-3">
        <ScrollRow layout="block" label={t("cluster.ha.haTitle")} hint={t("common.scrollHint")}>
        <table className="w-full text-left text-xs text-slate-600">
          <thead>
            <tr className="text-slate-400">
              <th className="py-1 pr-3 font-medium">{t("cluster.ha.haColNode")}</th>
              <th className="py-1 pr-3 font-medium">{t("cluster.ha.haColRole")}</th>
              <th className="py-1 pr-3 font-medium">{t("cluster.ha.haColFirmware")}</th>
              <th className="py-1 pr-3 font-medium">{t("cluster.ha.haColPfsync")}</th>
              <th className="py-1 font-medium">{t("cluster.ha.haColConfigSync")}</th>
            </tr>
          </thead>
          <tbody>
            {ha.nodes.map((n) => (
              <tr key={n.host_id} className="border-t border-slate-100">
                <td className="py-1.5 pr-3 font-medium text-slate-900">{n.host_name}</td>
                {n.reachable ? (
                  <>
                    <td className="py-1.5 pr-3">{n.role ?? "–"}</td>
                    <td className="py-1.5 pr-3">{n.firmware ?? "–"}</td>
                    <td className="py-1.5 pr-3">
                      {n.pfsync_interface
                        ? `${n.pfsync_interface}${n.pfsync_peer_ip ? ` → ${n.pfsync_peer_ip}` : ""}`
                        : t("cluster.ha.haPfsyncOff")}
                    </td>
                    <td className="py-1.5">
                      {n.config_sync_target
                        ? `→ ${n.config_sync_target}${n.sync_items.length ? ` (${n.sync_items.join(", ")})` : ""}`
                        : t("cluster.ha.haConfigSyncOff")}
                    </td>
                  </>
                ) : (
                  <td colSpan={4} className="py-1.5 text-red-500">{t("cluster.ha.haUnreachable")}</td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
        </ScrollRow>
      </div>
      <ul className="mt-3 space-y-1.5">
        {ha.checks.map((c, i) => (
          <li key={`${c.code}-${i}`} className="flex items-start gap-2 text-slate-700">
            {icon(c.level)}
            <span>{t(`cluster.ha.haCheck.${c.code}`, c.params)}</span>
          </li>
        ))}
      </ul>
    </details>
  );
}
