"use client";

import { useHost } from "@/components/host/HostShell";
import { useLanguage } from "@/components/LanguageProvider";
import { Card } from "@/components/ui/Card";
import { Collapsible } from "@/components/ui/Collapsible";
import { ScrollCard } from "@/components/ui/ScrollCard";
import { Skeleton } from "@/components/ui/Skeleton";
import { Spinner } from "@/components/ui/Spinner";
import { api, AliasOption, LiveRule, PolicyAlias, Rule } from "@/lib/api";
import { ShieldCheck, ShieldOff } from "lucide-react";
import { useEffect, useState } from "react";

/** Firewall › Rules & aliases: what OPNexus manages on this firewall, and (folded) what the firewall itself holds. */
export default function HostPolicyPage() {
  const { t, ts, errorMessage } = useLanguage();
  const { host, revision } = useHost();
  const id = host.id;
  const [rules, setRules] = useState<Rule[] | null>(null);
  const [liveRules, setLiveRules] = useState<LiveRule[] | null>(null);
  const [liveRulesError, setLiveRulesError] = useState<string | null>(null);
  const [aliases, setAliases] = useState<PolicyAlias[] | null>(null);
  const [liveAliases, setLiveAliases] = useState<AliasOption[] | null>(null);
  const [liveAliasesError, setLiveAliasesError] = useState<string | null>(null);

  useEffect(() => {
    api.listRules().then(setRules).catch(() => {});
    api.listAliases().then(setAliases).catch(() => {});
    api
      .getLiveRules(id)
      .then(setLiveRules)
      .catch((e) => setLiveRulesError(errorMessage(e, "hostDetail.liveRulesFailed")));
    api
      .getHostAliases(id)
      .then(setLiveAliases)
      .catch((e) => setLiveAliasesError(errorMessage(e, "hostDetail.liveAliasesFailed")));
    // `revision` changes after the take-over assistant of the page head added objects
  }, [id, revision]); // eslint-disable-line react-hooks/exhaustive-deps

  // effective_host_ids (not target_host_ids) so this also picks up rules/aliases that reach this host only via a device group.
  const managedRules = rules?.filter((r) => r.effective_host_ids.includes(id)) ?? [];
  const managedAliases = aliases?.filter((a) => a.effective_host_ids.includes(id)) ?? [];

  return (
    <div>
      <h2 className="mb-3 text-lg font-semibold text-slate-900">{t("hostDetail.managedRules")}</h2>
      <ScrollCard className="mb-8">
        {!rules ? (
          <div className="space-y-3 p-5">
            <Skeleton className="h-4 w-full" />
            <Skeleton className="h-4 w-5/6" />
          </div>
        ) : managedRules.length === 0 ? (
          <p className="px-5 py-6 text-center text-slate-400">{t("hostDetail.noManagedRules")}</p>
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
              <tr>
                <th className="px-5 py-3 font-medium">{t("common.description")}</th>
                <th className="px-5 py-3 font-medium">{t("hostDetail.colRule")}</th>
                <th className="px-5 py-3 font-medium">{t("hostDetail.colStatusOnHost")}</th>
              </tr>
            </thead>
            <tbody>
              {managedRules.map((rule) => {
                const dep = rule.deployments.find((d) => d.host_id === id);
                return (
                  <tr key={rule.id} className="border-b border-slate-100 last:border-0">
                    <td className="px-5 py-3 font-medium text-slate-900">{rule.description}</td>
                    <td className="px-5 py-3 text-slate-500">
                      {rule.interface} · {rule.direction === "in" ? t("rules.dirIn") : t("rules.dirOut")} · {rule.protocol} ·{" "}
                      {rule.source_net} → {rule.destination_net}
                      {rule.destination_port ? `:${rule.destination_port}` : ""}
                    </td>
                    <td className="px-5 py-3">
                      {dep ? (
                        <span className="text-slate-600">
                          {dep.status}
                          {dep.message && <span className="text-slate-400"> — {ts(dep.message)}</span>}
                        </span>
                      ) : (
                        <span className="text-slate-300">{t("hostDetail.notDeployed")}</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </ScrollCard>

      <Collapsible id="live-rules" title={t("hostDetail.liveRulesTitle")} count={liveRules?.length ?? null} className="mb-8">
        <Card className="max-h-[70vh] overflow-auto">
        {liveRulesError && <p className="px-5 py-6 text-sm text-red-600">{liveRulesError}</p>}
        {!liveRulesError && !liveRules && (
          <div className="space-y-3 p-5">
            <div className="mb-2 flex items-center gap-2 text-sm text-slate-400">
              <Spinner size={14} />
              {t("hostDetail.fetchingRules")}
            </div>
            {[0, 1, 2, 3].map((i) => (
              <Skeleton key={i} className="h-4 w-full" />
            ))}
          </div>
        )}
        {liveRules && (
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
              <tr>
                <th className="px-5 py-3 font-medium"><span className="sr-only">{t("common.actions")}</span></th>
                <th className="px-5 py-3 font-medium">{t("common.description")}</th>
                <th className="px-5 py-3 font-medium">{t("logs.interface")}</th>
                <th className="px-5 py-3 font-medium">{t("fields.direction")}</th>
                <th className="px-5 py-3 font-medium">{t("nat.protocol")}</th>
                <th className="px-5 py-3 font-medium">{t("drift.colSourceDest")}</th>
                <th className="px-5 py-3 font-medium">{t("logs.action")}</th>
                <th className="px-5 py-3 font-medium">{t("hostDetail.colOrigin")}</th>
              </tr>
            </thead>
            <tbody>
              {liveRules.map((rule) => (
                <tr key={rule.uuid} className="border-b border-slate-100 last:border-0">
                  <td className="px-5 py-3">
                    {rule.enabled ? (
                      <ShieldCheck size={15} className="text-emerald-500" />
                    ) : (
                      <ShieldOff size={15} className="text-slate-300" />
                    )}
                  </td>
                  <td className="px-5 py-3 text-slate-900">{rule.description}</td>
                  <td className="px-5 py-3 text-slate-500">{rule.interface_label ?? "—"}</td>
                  <td className="px-5 py-3 text-slate-500">{rule.direction_label}</td>
                  <td className="px-5 py-3 text-slate-500">{rule.protocol_label ?? "any"}</td>
                  <td className="px-5 py-3 text-slate-500">
                    {rule.source_net}
                    {rule.source_port ? `:${rule.source_port}` : ""} → {rule.destination_net}
                    {rule.destination_port ? `:${rule.destination_port}` : ""}
                  </td>
                  <td className="px-5 py-3">
                    <span
                      className={
                        rule.action === "pass"
                          ? "rounded-full bg-emerald-100 px-2 py-0.5 text-xs font-medium text-emerald-700"
                          : "rounded-full bg-red-100 px-2 py-0.5 text-xs font-medium text-red-700"
                      }
                    >
                      {rule.action_label}
                    </span>
                  </td>
                  <td className="px-5 py-3">
                    {rule.is_automatic ? (
                      <span className="text-xs text-slate-400">{t("hostDetail.automatic")}</span>
                    ) : (
                      <span className="text-xs text-slate-500">{t("hostDetail.custom")}</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      </Collapsible>

      <h2 className="mb-3 mt-8 text-lg font-semibold text-slate-900">{t("hostDetail.managedAliases")}</h2>
      <ScrollCard className="mb-8">
        {!aliases ? (
          <div className="space-y-3 p-5">
            <Skeleton className="h-4 w-full" />
            <Skeleton className="h-4 w-5/6" />
          </div>
        ) : managedAliases.length === 0 ? (
          <p className="px-5 py-6 text-center text-slate-400">{t("hostDetail.noManagedAliases")}</p>
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
              <tr>
                <th className="px-5 py-3 font-medium">{t("hosts.name")}</th>
                <th className="px-5 py-3 font-medium">{t("aliases.content")}</th>
                <th className="px-5 py-3 font-medium">{t("hostDetail.colStatusOnHost")}</th>
              </tr>
            </thead>
            <tbody>
              {managedAliases.map((alias) => {
                const dep = alias.deployments.find((d) => d.host_id === id);
                return (
                  <tr key={alias.id} className="border-b border-slate-100 last:border-0">
                    <td className="px-5 py-3 font-mono font-medium text-slate-900">{alias.name}</td>
                    <td className="px-5 py-3 whitespace-pre-wrap text-slate-500">{alias.content || t("aliases.empty")}</td>
                    <td className="px-5 py-3">
                      {dep ? (
                        <span className="text-slate-600">
                          {dep.status}
                          {dep.message && <span className="text-slate-400"> — {ts(dep.message)}</span>}
                        </span>
                      ) : (
                        <span className="text-slate-300">{t("hostDetail.notDeployed")}</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </ScrollCard>

      <Collapsible title={t("hostDetail.liveAliasesTitle")} count={liveAliases?.length ?? null} className="mb-8">
        <Card className="max-h-[70vh] overflow-auto">
        {liveAliasesError && <p className="px-5 py-6 text-sm text-red-600">{liveAliasesError}</p>}
        {!liveAliasesError && !liveAliases && (
          <div className="space-y-3 p-5">
            <div className="mb-2 flex items-center gap-2 text-sm text-slate-400">
              <Spinner size={14} />
              {t("hostDetail.fetchingAliases")}
            </div>
            {[0, 1, 2, 3].map((i) => (
              <Skeleton key={i} className="h-4 w-full" />
            ))}
          </div>
        )}
        {liveAliases && (
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
              <tr>
                <th className="px-5 py-3 font-medium"><span className="sr-only">{t("common.actions")}</span></th>
                <th className="px-5 py-3 font-medium">{t("hosts.name")}</th>
                <th className="px-5 py-3 font-medium">{t("aliases.typeLabel")}</th>
                <th className="px-5 py-3 font-medium">{t("aliases.content")}</th>
                <th className="px-5 py-3 font-medium">{t("common.description")}</th>
              </tr>
            </thead>
            <tbody>
              {liveAliases.map((alias) => (
                <tr key={alias.name} className="border-b border-slate-100 last:border-0">
                  <td className="px-5 py-3">
                    {alias.enabled ? (
                      <ShieldCheck size={15} className="text-emerald-500" />
                    ) : (
                      <ShieldOff size={15} className="text-slate-300" />
                    )}
                  </td>
                  <td className="px-5 py-3 font-mono text-slate-900">{alias.name}</td>
                  <td className="px-5 py-3 text-slate-500">{alias.type}</td>
                  <td className="px-5 py-3 whitespace-pre-wrap text-slate-500">{alias.content || t("aliases.empty")}</td>
                  <td className="px-5 py-3 text-slate-500">{alias.description || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      </Collapsible>
    </div>
  );
}
