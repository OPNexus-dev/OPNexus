"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { Rocket, ShieldCheck } from "lucide-react";
import { api, BlocklistRule, BlocklistShadow, Rule } from "@/lib/api";
import { useLanguage } from "@/components/LanguageProvider";
import { wordText } from "@/lib/reviewValue";
import { useCan } from "@/lib/usePermissions";
import { useReadOnlyFor } from "@/lib/useReadOnly";
import { BlocklistNav, useBlocklist } from "@/components/blocklist/shared";
import { RolloutBar } from "@/components/blocklist/RolloutBar";
import { RuleReview } from "@/components/RuleReview";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { useConfirm } from "@/components/ui/Confirm";
import { Loading } from "@/components/ui/Loading";
import { PageHeader } from "@/components/ui/PageHeader";
import { useToast } from "@/components/ui/Toast";
import { WriteLock } from "@/components/ui/WriteLock";
import { confirmToast } from "@/lib/deployWindow";

export default function BlocklistFirewallsPage() {
  const { t, errorMessage } = useLanguage();
  const router = useRouter();
  const toast = useToast();
  const confirmAction = useConfirm();
  const readOnly = useReadOnlyFor("policy.write");
  const canDeploy = useCan("policy.deploy");
  const { data, error, load } = useBlocklist();
  const [review, setReview] = useState<Rule | null>(null);
  const [failed, setFailed] = useState<string | null>(null);
  const [shadow, setShadow] = useState<BlocklistShadow[] | null>(null);

  const configured = data?.configured;
  useEffect(() => {
    if (configured === false) router.replace("/blocklist");
    if (configured) api.blocklistShadowing().then((out) => setShadow(out.hosts)).catch(() => setShadow(null));
  }, [configured, router]);

  async function openRule(id: string) {
    setFailed(null);
    try {
      const rule = (await api.listRules()).find((r) => r.id === id);
      if (rule) setReview(rule);
    } catch (e) {
      setFailed(errorMessage(e, "blocklist.loadFailed"));
    }
  }

  async function confirmRule(id: string) {
    setFailed(null);
    try {
      toast.show(...confirmToast(await api.confirmRule(id), t));
      load();
    } catch (e) {
      setFailed(errorMessage(e, "rules.confirmFailed"));
    }
  }

  async function release() {
    if (!(await confirmAction(t("blocklist.releaseConfirm"), { danger: true }))) return;
    try {
      await api.releaseBlocklist();
      router.push("/blocklist");
    } catch (e) {
      setFailed(errorMessage(e, "review.actionFailed"));
    }
  }

  const ruleState = (rule: BlocklistRule, hostId: string) => rule.deployments.find((d) => d.host_id === hostId)?.status ?? "none";

  return (
    <div>
      <PageHeader title={t("blocklist.title")} info={t("blocklist.subtitle")} tabs={<BlocklistNav active="firewalls" />} />
      {(error || failed) && <p role="alert" className="mb-3 text-sm text-red-700">{failed ?? error}</p>}
      {data === null && !error && <Card className="p-6"><Loading>{t("common.loading")}</Loading></Card>}
      {data?.configured && (
        <div className="space-y-4">
          <RolloutBar data={data} reload={load} />
          <Card className="p-4">
            <h2 className="mb-2 text-sm font-semibold text-slate-900">{t("blocklist.rules")}</h2>
            <ul className="space-y-2">
              {data.rules.map((rule) => (
                <li key={rule.id} className="flex flex-wrap items-center justify-between gap-2 text-sm">
                  <span className="text-slate-700">{rule.description} · {rule.interface}{rule.enabled ? "" : ` · ${t("blocklist.ruleOff")}`}</span>
                  <span className="flex gap-2">
                    {rule.deployments.some((d) => d.status === "pending") && (
                      <WriteLock permission="policy.write"><Button variant="secondary" disabled={readOnly} onClick={() => confirmRule(rule.id)}><ShieldCheck size={14} />{t("rules.confirm")}</Button></WriteLock>
                    )}
                    <WriteLock permission="policy.deploy"><Button variant="outline" disabled={!canDeploy} onClick={() => openRule(rule.id)}><Rocket size={14} />{t("rules.reviewPush")}</Button></WriteLock>
                  </span>
                </li>
              ))}
              {data.rules.length === 0 && <li className="text-sm text-flame-800">{t("blocklist.noRuleLeft")}</li>}
            </ul>
          </Card>
          <Card>
            <ul className="divide-y divide-slate-100">
              {data.hosts.map((host) => {
                const found = shadow?.find((s) => s.host_id === host.host_id);
                return (
                  <li key={host.host_id} className="space-y-1 p-4 text-sm">
                    <p className="font-medium text-slate-900">{host.host_name}</p>
                    <p className="text-slate-600">
                      {t("blocklist.listState", { state: host.status ? t(`blocklist.status.${host.status}`) : t("blocklist.status.none") })}
                      {(host.missing.length > 0 || host.extra.length > 0) && ` · ${t("blocklist.difference", { missing: host.missing.length, extra: host.extra.length })}`}
                    </p>
                    <p className="text-slate-600">{data.rules.map((rule) => `${wordText(t, "ipprotocol", rule.ipprotocol) ?? rule.ipprotocol}: ${t(`blocklist.status.${ruleState(rule, host.host_id)}`)}`).join(" · ")}</p>
                    {host.message && <p className="break-words text-red-700">{host.message}</p>}
                    {found && found.rules.length > 0 && (
                      <details className="rounded-lg bg-flame-50 p-3 text-flame-800">
                        <summary className="cursor-pointer">{t("blocklist.shadow", { count: found.rules.length })}</summary>
                        <ul className="mt-2 list-disc pl-5">
                          {found.rules.map((r, i) => <li key={i} className="break-words">{r.description || "—"} ({r.source})</li>)}
                        </ul>
                      </details>
                    )}
                  </li>
                );
              })}
            </ul>
          </Card>
          <div className="flex justify-end">
            <WriteLock permission="policy.write"><Button variant="dangerSubtle" disabled={readOnly} onClick={release}>{t("blocklist.release")}</Button></WriteLock>
          </div>
        </div>
      )}
      {review && <RuleReview rule={review} mode="preview" onClose={() => setReview(null)} onDeployed={() => { setReview(null); load(); }} onChanged={load} onRestore={() => setReview(null)} />}
    </div>
  );
}
