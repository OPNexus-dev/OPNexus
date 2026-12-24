"use client";

// 1.45 K4: the running state of a Kea HA pair as one node sees it, read from the Kea log of the firewall (the server reduces it to a state word, a
// partner word, times and a yes/no; no log line, MAC address or client id reaches the browser). Used in the Kea HA card (one node) and in the
// cluster row (one block per node). No line in the log means "unknown", never "fine".
import { useLanguage } from "@/components/LanguageProvider";
import { Badge, BadgeTone } from "@/components/ui/Badge";
import { api } from "@/lib/api";
import { KeaHaState, keaStateTime, keaStateWord } from "@/lib/dhcp";
import { useEffect, useState } from "react";

const WORD_TONE: Record<string, BadgeTone> = { "hot-standby": "success", ready: "info", syncing: "info", waiting: "warning", "partner-down": "danger", unknown: "neutral" };

export type DhcpKeaHaStateProps = {
  hostId: string;
  /** Name of the node, shown as a heading in the cluster row; the card of one node leaves it out. */
  nodeName?: string;
  /** Cluster row: reports the state this node answered, so the row can show it as the partner state of the other node. */
  onState?: (state: KeaHaState) => void;
  /** Cluster row: the other node of the pair, read from ITS log (the partner value of this node's own log is only as old as its last change). */
  partnerLive?: { name: string; state: KeaHaState | null };
  /** A setup is saved on this firewall and not applied (1.46): the log describes the running Kea, not the saved setup, so the state is marked "not current". */
  stale?: boolean;
  /** Read again when this changes (the card above has read the firewall again after a sync or an apply; the log read before would be the old state). */
  reloadKey?: unknown;
};

export function DhcpKeaHaState({ hostId, nodeName, onState, partnerLive, stale, reloadKey }: DhcpKeaHaStateProps) {
  const { t, errorMessage } = useLanguage();
  const [data, setData] = useState<KeaHaState | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let cancelled = false;
    setError(null);
    // started in a promise chain, so a failure of any kind ends up in the error line and not in the render
    Promise.resolve()
      .then(() => api.getKeaHaState(hostId))
      .then((d) => {
        if (cancelled) return;
        setData(d);
        onState?.(d);
      })
      .catch((e) => !cancelled && setError(errorMessage(e, "dhcp.kea.state.loadFailed")));
    return () => {
      cancelled = true;
    };
    // errorMessage changes with the language only; a language switch must not read the firewall again
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hostId, reloadKey]);
  const word = (w: string | null | undefined) => t(`dhcp.kea.state.word.${keaStateWord(w)}`);
  // Nothing to show for a firewall without Kea or with HA off (the card and the cluster row say that elsewhere).
  if (data && (data.status === "none" || data.ha_enabled === false)) return null;
  return (
    <div className="px-5 py-2" data-testid="kea-ha-state">
      <h3 className="text-sm font-semibold text-slate-700">{nodeName ? `${t("dhcp.kea.state.title")}: ${nodeName}` : t("dhcp.kea.state.title")}</h3>
      {stale && (
        <p role="status" className="mt-1 rounded border border-amber-300 bg-amber-50 px-2 py-1 text-xs text-amber-900" data-testid="kea-ha-state-stale">
          {t("dhcp.kea.state.stale")}
        </p>
      )}
      {error && (
        <p role="alert" className="pt-1 text-sm text-slate-700" data-testid="kea-ha-state-error">
          {error}
        </p>
      )}
      {!data && !error && <p className="pt-1 text-sm text-slate-500">{t("common.loading")}</p>}
      {data?.status === "forbidden" && <p className="pt-1 text-sm text-slate-700" data-testid="kea-ha-state-forbidden">{t("dhcp.kea.state.forbidden")}</p>}
      {data?.status === "unavailable" && <p className="pt-1 text-sm text-slate-700" data-testid="kea-ha-state-unavailable">{t("dhcp.kea.state.unavailable")}</p>}
      {data?.status === "ok" && (
        <>
          <dl className={`grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 pt-1 text-sm${stale ? " opacity-60" : ""}`} data-testid="kea-ha-state-facts">
            <dt className="text-slate-500">{t("dhcp.kea.state.node")}</dt>
            <dd>
              <Badge tone={WORD_TONE[data.state] ?? "neutral"}>{word(data.state)}</Badge>
            </dd>
            {partnerLive?.state?.status === "ok" && partnerLive.state.state !== "unknown" && (
              <>
                <dt className="text-slate-500">{t("dhcp.kea.state.partnerLive", { name: partnerLive.name })}</dt>
                <dd className="text-slate-800" data-testid="kea-ha-state-partner-live">{word(partnerLive.state.state)}</dd>
              </>
            )}
            <dt className="text-slate-500">{t("dhcp.kea.state.partner")}</dt>
            <dd className="text-slate-800">{word(data.partner_state)}</dd>
            {data.changed_at && (
              <>
                <dt className="text-slate-500">{t("dhcp.kea.state.changedAt")}</dt>
                <dd className="font-mono text-slate-800">{keaStateTime(data.changed_at)}</dd>
              </>
            )}
            <dt className="text-slate-500">{t("dhcp.kea.state.dhcp")}</dt>
            <dd className="text-slate-800">{t(`dhcp.kea.state.dhcp_${data.local_dhcp}`)}</dd>
            {data.partner_interrupted && (
              <>
                <dt className="text-slate-500">{t("dhcp.kea.state.interrupted")}</dt>
                <dd className="text-slate-800" data-testid="kea-ha-state-interrupted">
                  <span className="font-mono">{keaStateTime(data.interrupted_since)}</span> {t("dhcp.kea.state.interruptedFor", { minutes: Math.floor((data.interrupted_seconds ?? 0) / 60) })}
                </dd>
              </>
            )}
          </dl>
          {(data.service === "stopped" || data.service === "disabled") && <p className="pt-1 text-sm text-slate-700">{t("dhcp.kea.state.serviceOff")}</p>}
          {data.service !== "stopped" && data.service !== "disabled" && data.config_failed && (
            <p role="alert" className="pt-1 text-sm text-slate-800" data-testid="kea-ha-state-config-failed">
              {t("dhcp.kea.state.configFailed")}
            </p>
          )}
          {data.service !== "stopped" && data.service !== "disabled" && data.state === "unknown" && !data.config_failed && (
            <p className="pt-1 text-sm text-slate-700" data-testid="kea-ha-state-unknown">
              {t("dhcp.kea.state.noLine")} {data.truncated && t("dhcp.kea.state.truncated")}
            </p>
          )}
          <p className="pt-1 text-xs text-slate-500">{t("dhcp.kea.state.clock")}</p>
          {data.findings.map((f) =>
            f.passed === false ? (
              <div key={f.id} className="pt-2" data-testid="kea-ha-state-single-node">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone="warning">{t("network.dhcp.checks.severity.warning")}</Badge>
                  <span className="text-sm font-medium text-slate-800">{t("dhcp.kea.state.single_node.title")}</span>
                </div>
                <p className="pt-1 text-xs text-slate-500">{t("dhcp.kea.state.single_node.text")}</p>
                <p className="pt-1 text-xs text-slate-700">{t("dhcp.kea.state.single_node.detail", { state: word(String(f.params.state ?? "")), since: keaStateTime(String(f.params.since ?? "")) })}</p>
                {f.params.dhcp === "off" && <p className="pt-1 text-xs text-slate-700">{t("dhcp.kea.state.single_node.dhcpOff")}</p>}
                {f.params.partner_in_opnexus === false && <p className="pt-1 text-xs text-slate-700">{t("dhcp.kea.state.single_node.notRegistered")}</p>}
              </div>
            ) : f.passed === null ? (
              <p key={f.id} className="pt-1 text-xs text-slate-600" data-testid="kea-ha-state-undecided">
                {t(`dhcp.kea.state.reason.${["log_forbidden", "log_unavailable", "kea_off", "no_state_line", "starting"].includes(String(f.params.reason)) ? String(f.params.reason) : "unknown"}`)}
              </p>
            ) : null,
          )}
          {data.recent.length > 0 && (
            <details className="pt-2" data-testid="kea-ha-state-recent">
              <summary className="cursor-pointer text-sm text-slate-600">{t("dhcp.kea.state.recent", { n: data.recent.length })}</summary>
              <ul className="pt-1 text-xs text-slate-700">
                {data.recent.map((e, i) => (
                  <li key={i} className="font-mono">
                    {keaStateTime(e.at)}{" "}
                    {e.kind === "restart"
                      ? t("dhcp.kea.state.restarted")
                      : t("dhcp.kea.state.changed", { from: word(e.from_state), to: word(e.to_state), partner: word(e.partner_state) })}
                  </li>
                ))}
              </ul>
            </details>
          )}
        </>
      )}
    </div>
  );
}
