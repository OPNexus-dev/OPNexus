"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { Rocket, ShieldCheck } from "lucide-react";
import { api, Blocklist, PolicyAlias } from "@/lib/api";
import { useLanguage } from "@/components/LanguageProvider";
import { useCan } from "@/lib/usePermissions";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { useToast } from "@/components/ui/Toast";
import { WriteLock } from "@/components/ui/WriteLock";
import { AliasReview } from "@/components/AliasReview";
import { canConfirm, confirmToast, windowHasRunOut } from "@/lib/deployWindow";
import { outOfDate, rulesMissing } from "./shared";

/** The one next step of the list: roll out what changed (the ordinary alias preview), confirm it, or - once - roll out the rules. */
export function RolloutBar({ data, reload }: { data: Blocklist; reload: () => void }) {
  const { t, errorMessage } = useLanguage();
  const router = useRouter();
  const toast = useToast();
  const canDeploy = useCan("policy.deploy");
  const [review, setReview] = useState<PolicyAlias | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);
  if (!data.alias) return null;
  const aliasId = data.alias.id;
  const deployments = data.hosts.filter((h) => h.status).map((h) => ({ status: h.status as string, revert_deadline: h.revert_deadline, host_name: h.host_name }));
  const changed = outOfDate(data);
  const noRules = rulesMissing(data);
  const pending = deployments.filter((d) => d.status === "pending");
  const seconds = Math.max(0, ...pending.map((d) => (d.revert_deadline ? Math.round((new Date(d.revert_deadline).getTime() - now) / 1000) : 0)));

  async function openReview() {
    setError(null);
    try {
      const alias = (await api.listAliases()).find((a) => a.id === aliasId);
      if (alias) setReview(alias);
    } catch (e) {
      setError(errorMessage(e, "blocklist.loadFailed"));
    }
  }

  async function confirm() {
    setBusy(true);
    setError(null);
    try {
      const out = await api.confirmAlias(aliasId);
      toast.show(...confirmToast(out, t));
      reload();
    } catch (e) {
      setError(errorMessage(e, "rules.confirmFailed"));
    } finally {
      setBusy(false);
    }
  }

  const bar = (text: string, action: React.ReactNode) => (
    <Card className="mb-4 flex flex-wrap items-center justify-between gap-3 p-4">
      <p className="text-sm text-slate-700" role="status">{text}</p>
      {action}
    </Card>
  );

  return (
    <>
      {error && <p role="alert" className="mb-3 text-sm text-red-700">{error}</p>}
      {pending.length > 0 ? (
        canConfirm(deployments, now)
          ? bar(t("blocklist.bar.pending", { seconds }), <WriteLock permission="policy.write"><Button variant="secondary" onClick={confirm} loading={busy}><ShieldCheck size={14} />{t("rules.confirm")}</Button></WriteLock>)
          : windowHasRunOut(deployments, now) ? bar(t("rules.windowRanOut"), null) : null
      ) : changed.length > 0 ? (
        bar(t("blocklist.bar.changed", { count: changed.length }), <WriteLock permission="policy.deploy"><Button onClick={openReview} disabled={!canDeploy}><Rocket size={14} />{t("rules.reviewPush")}</Button></WriteLock>)
      ) : noRules.length > 0 && data.entries.length > 0 ? (
        bar(t("blocklist.bar.noRules", { count: noRules.length }), <Button variant="outline" onClick={() => router.push("/blocklist/firewalls")}>{t("blocklist.bar.toRules")}</Button>)
      ) : null}
      {review && <AliasReview alias={review} mode="preview" onClose={() => setReview(null)} onDeployed={() => { setReview(null); reload(); }} onChanged={reload} onRestore={() => setReview(null)} />}
    </>
  );
}
