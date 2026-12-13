"use client";

// P2-09 (1.44 Phase 2): the card "Kea high availability" on Netzwerk › DHCP. Configuration only: OPNsense has no call for the running state of the
// Kea pair, so this shows what is configured (HA on or off, the name of this node, the peers) and the checks that need this node only. The checks
// across both nodes are on the cluster comparison (KeaHaClusterRow). No secret is read or shown; the peer URL appears as host and port.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge, BadgeTone } from "@/components/ui/Badge";
import { api } from "@/lib/api";
import { DhcpServices, KeaHaFinding, KeaHaNode, keaHaDetails, keaHaKey } from "@/lib/dhcp";
import { useEffect, useState } from "react";
import { Empty, TableProps, dash } from "./shared";

export type DhcpKeaHaProps = TableProps & { /** What the page knows about the DHCP services of this firewall (null while it loads). */ services: DhcpServices | null };

const TONE: Record<KeaHaFinding["severity"], BadgeTone> = { error: "danger", warning: "warning", info: "info" };

/** The findings of the Kea HA checks: what was found with its details, what could not be decided with the reason, a folded list of the passed ones. */
export function KeaHaFindingList({ findings, testId }: { findings: KeaHaFinding[]; testId: string }) {
  const { t } = useLanguage();
  const found = findings.filter((f) => f.passed === false);
  const undecided = findings.filter((f) => f.passed === null);
  const passed = findings.filter((f) => f.passed === true);
  return (
    <div data-testid={testId}>
      {found.length > 0 && (
        <ul data-testid={`${testId}-found`}>
          {found.map((f) => (
            <li key={f.id} className="border-b border-slate-100 py-2 last:border-0" data-testid={`kea-ha-${keaHaKey(f.id)}`}>
              <div className="flex flex-wrap items-center gap-2 px-5">
                <Badge tone={TONE[f.severity]}>{t(`network.dhcp.checks.severity.${f.severity}`)}</Badge>
                <span className="text-sm font-medium text-slate-800">{t(`network.dhcp.keaHa.checks.${keaHaKey(f.id)}.title`)}</span>
              </div>
              <p className="px-5 pt-1 text-xs text-slate-500">{t(`network.dhcp.keaHa.checks.${keaHaKey(f.id)}.text`)}</p>
              {keaHaDetails(f).map(([key, params], i) => (
                <p key={i} className="px-5 pt-1 font-mono text-xs text-slate-700">
                  {t(key, params)}
                </p>
              ))}
            </li>
          ))}
        </ul>
      )}
      {undecided.length > 0 && (
        <ul data-testid={`${testId}-undecided`}>
          {undecided.map((f) => (
            <li key={f.id} className="border-b border-slate-100 py-2 last:border-0" data-testid={`kea-ha-${keaHaKey(f.id)}`}>
              <div className="flex flex-wrap items-center gap-2 px-5">
                <Badge tone="neutral">{t("network.dhcp.checks.undecided")}</Badge>
                <span className="text-sm font-medium text-slate-800">{t(`network.dhcp.keaHa.checks.${keaHaKey(f.id)}.title`)}</span>
              </div>
              <p className="px-5 pt-1 text-xs text-slate-600">{t(`network.dhcp.keaHa.reason.${String(f.params.reason ?? "unknown")}`)}</p>
            </li>
          ))}
        </ul>
      )}
      {passed.length > 0 && (
        <details className="border-t border-slate-100 px-5 py-2" data-testid={`${testId}-passed`}>
          <summary className="cursor-pointer text-sm text-slate-600">{t("network.dhcp.checks.passedSummary", { n: passed.length })}</summary>
          <ul className="pt-1">
            {passed.map((f) => (
              <li key={f.id} className="py-0.5 text-sm text-slate-600">
                <Badge tone="success">{t("network.dhcp.checks.ok")}</Badge> {t(`network.dhcp.keaHa.checks.${keaHaKey(f.id)}.title`)}
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}

/** The card. Nothing at all while Kea is known to be missing; `network` changes after a change on the page, then it reads again. */
export function DhcpKeaHa({ network, services }: DhcpKeaHaProps) {
  const { t, errorMessage } = useLanguage();
  const [data, setData] = useState<KeaHaNode | null>(null);
  const [error, setError] = useState<string | null>(null);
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
  }, [network, keaThere]);
  if (!keaThere) return null;
  const ha = data?.kea_ha ?? null;
  return (
    <section data-testid="dhcp-kea-ha">
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 px-5 py-3">
        <h2 className="text-sm font-semibold text-slate-700">{t("network.dhcp.keaHa.title")}</h2>
        {data && data.status === "ok" && <Badge tone={ha?.enabled ? "success" : "neutral"}>{t(ha?.enabled ? "network.dhcp.keaHa.on" : "network.dhcp.keaHa.offBadge")}</Badge>}
      </div>
      <p className="px-5 pt-2 text-xs text-slate-500">{t("network.dhcp.keaHa.hint")}</p>
      {error && (
        <p role="alert" className="px-5 py-2 text-sm text-slate-700" data-testid="dhcp-kea-ha-error">
          {error}
        </p>
      )}
      {!data && !error && <Empty text={t("common.loading")} />}
      {data?.status === "unavailable" && <p className="px-5 py-2 text-sm text-slate-700">{t("network.dhcp.keaHa.unavailable")}</p>}
      {data?.status === "ok" && ha && !ha.enabled && <p className="px-5 py-2 text-sm text-slate-600">{t("network.dhcp.keaHa.off")}</p>}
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
        </>
      )}
    </section>
  );
}
