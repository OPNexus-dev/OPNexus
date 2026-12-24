"use client";

// P2-09 (1.44 Phase 2): the card "Kea high availability" on Netzwerk › DHCP. It shows what is configured (HA on or off, the name of this node, the peers) and
// the checks that need this node only. The checks across both nodes are on the cluster comparison (KeaHaClusterRow). No secret is read or shown; the peer
// URL appears as host and port. OPNsense has no call for the running state of the Kea pair; since 1.45 K4 the state card (DhcpKeaHaState) reads it from the
// Kea log of the firewall, which is the state at the last change and can be out of date: configuration and state are two different things.
// 1.45 K3: the button "Copy configuration to partner now" (HaSyncNow) sits here.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { InfoTip } from "@/components/ui/Tooltip";
import { api } from "@/lib/api";
import { DhcpServices, KeaHaNode } from "@/lib/dhcp";
import { NETWORK_CHANGED_EVENT } from "@/lib/events";
import { useHolds } from "@/lib/usePermissions";
import { useEffect, useState } from "react";
import { DhcpKeaHaSetupButton } from "./DhcpKeaHaSetup";
import { DhcpKeaHaState } from "./DhcpKeaHaState";
import { KeaHaFindingList } from "./KeaHaFindingList";
import { HaSyncNow } from "./HaSyncNow";
import { Empty, TableProps, dash } from "./shared";

// moved to ./KeaHaFindingList (1.45 K2, so the setup assistant can use it without an import cycle); the old import path keeps working
export { KeaHaFindingList } from "./KeaHaFindingList";

export type DhcpKeaHaProps = TableProps & { /** What the page knows about the DHCP services of this firewall (null while it loads). */ services: DhcpServices | null };

/** The card. Nothing at all while Kea is known to be missing; `network` changes after a change on the page, then it reads again. */
export function DhcpKeaHa({ network, services, readOnly }: DhcpKeaHaProps) {
  const { t, errorMessage } = useLanguage();
  const [data, setData] = useState<KeaHaNode | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [again, setAgain] = useState(0);      // after a sync the card reads the firewall once more
  const [assistantOpen, setAssistantOpen] = useState(false);   // the setup assistant is open: the card keeps it mounted whatever the card reads meanwhile (F-A)
  const mayOperate = useHolds("hosts.operate");
  const keaThere = services !== null && services.kea.installed === true;
  useEffect(() => {
    if (!keaThere) return;
    let cancelled = false;
    setError(null);
    // the call is started in a promise chain, so a failure of any kind ends up in the error line and not in the render
    Promise.resolve()
      .then(() => api.getKeaHa(network.host_id))
      .then((d) => !cancelled && setData(d))
      .catch((e) => !cancelled && setError(errorMessage(e, "network.dhcp.keaHa.loadFailed")));
    return () => {
      cancelled = true;
    };
    // errorMessage changes with the language only; a language switch must not read the firewall again
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [network, keaThere, again]);
  if (!keaThere) return null;
  const ha = data?.kea_ha ?? null;
  // A setup that was saved and not applied: the configuration says "HA on", but Kea runs without it (1.45 rc2, F-A). Said plainly instead of "HA on".
  const saved = data?.status === "ok" ? data.saved_batch ?? null : null;
  const mayRun = !readOnly && mayOperate;
  return (
    <section data-testid="dhcp-kea-ha">
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 px-5 py-3">
        <h2 className="flex items-center gap-1.5 text-sm font-semibold text-slate-700">
          {t("network.dhcp.keaHa.title")}
          <InfoTip text={t("network.dhcp.keaHa.hint")} size={13} />
        </h2>
        {data && data.status === "ok" && saved && ha?.enabled && <Badge tone="warning" data-testid="dhcp-kea-ha-pending-badge">{t("network.dhcp.keaHa.pendingBadge")}</Badge>}
        {data && data.status === "ok" && !(saved && ha?.enabled) && <Badge tone={ha?.enabled ? "success" : "neutral"}>{t(ha?.enabled ? "network.dhcp.keaHa.on" : "network.dhcp.keaHa.offBadge")}</Badge>}
      </div>
      {error && (
        <p role="alert" className="px-5 py-2 text-sm text-slate-700" data-testid="dhcp-kea-ha-error">
          {error}
        </p>
      )}
      {!data && !error && <Empty text={t("common.loading")} />}
      {data?.status === "unavailable" && <p className="px-5 py-2 text-sm text-slate-700">{t("network.dhcp.keaHa.unavailable")}</p>}
      {data?.status === "ok" && ha && !ha.enabled && <p className="px-5 py-2 text-sm text-slate-600">{t("network.dhcp.keaHa.off")}</p>}
      {data?.status === "ok" && saved && (
        <div role="status" className="mx-5 my-2 rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900" data-testid="dhcp-kea-ha-pending">
          <p className="font-medium">{t("network.dhcp.keaHa.pendingTitle")}</p>
          <p className="pt-1">{t("network.dhcp.keaHa.pendingText")}</p>
          <p className="pt-1 text-xs">{t("network.dhcp.keaHa.pendingDrop")}</p>
        </div>
      )}
      {/* The assistant stays mounted while it is open, also when the card now reads "HA on" (saving switches it on in the configuration) */}
      {/* (an open assistant does not depend on what the card reads: Kea restarts while it applies, and that read can fail) */}
      {mayRun && (assistantOpen || (data?.status === "ok" && ha && (!ha.enabled || !!saved))) && (
        <DhcpKeaHaSetupButton hostId={network.host_id} hostName={network.host_name} haOn={ha?.enabled ?? false} savedBatch={saved?.batch_id ?? null} onOpenChange={setAssistantOpen} onDone={() => { setAgain((n) => n + 1); window.dispatchEvent(new Event(NETWORK_CHANGED_EVENT)); }} />
      )}
      {data?.status === "ok" && <HaSyncNow hostId={network.host_id} hostName={network.host_name} readOnly={readOnly} onDone={() => setAgain((n) => n + 1)} />}
      {data?.status === "ok" && ha?.enabled && (
        <>
          <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 px-5 py-2 text-sm" data-testid="dhcp-kea-ha-settings">
            <dt className="text-slate-500">{t("network.dhcp.keaHa.name")}</dt>
            <dd className="font-mono text-slate-800">
              {ha.this_server_name_effective || dash}
              {!ha.explicit_name && <span className="ml-2 font-sans text-xs text-slate-500">{t("network.dhcp.keaHa.nameFallback")}</span>}
            </dd>
            <dt className="text-slate-500">{t("network.dhcp.keaHa.peers")}</dt>
            <dd>
              {ha.peers.length === 0 ? (
                <span className="text-slate-600">{t("network.dhcp.keaHa.noPeers")}</span>
              ) : (
                <ul>
                  {ha.peers.map((p, i) => (
                    <li key={i} className="font-mono text-slate-800" data-testid="dhcp-kea-ha-peer">
                      {p.name} <span className="font-sans text-xs text-slate-500">({t(`network.dhcp.keaHa.role.${p.role === "primary" || p.role === "standby" ? p.role : "other"}`)})</span> {p.url_host}
                      {p.url_port ? `:${p.url_port}` : ""}
                    </li>
                  ))}
                </ul>
              )}
            </dd>
          </dl>
          <KeaHaFindingList findings={data.findings} testId="dhcp-kea-ha-checks" />
          <DhcpKeaHaState hostId={network.host_id} stale={!!saved} reloadKey={data} />
        </>
      )}
    </section>
  );
}
