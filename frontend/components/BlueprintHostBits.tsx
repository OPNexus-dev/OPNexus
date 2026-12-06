"use client";

import { Rocket } from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { api } from "@/lib/api";
import { BlueprintRun, isOpenRun } from "@/lib/blueprints";
import { useBlueprintNav } from "@/lib/blueprintNav";
import { useCan } from "@/lib/usePermissions";

/** The set-up runs that are still open, by host id; nothing is asked while blueprints are switched off. */
export function useOpenBlueprintRuns(): Record<string, BlueprintRun> {
  const { visible } = useBlueprintNav();
  const [runs, setRuns] = useState<Record<string, BlueprintRun>>({});
  useEffect(() => {
    if (!visible) { setRuns({}); return; }
    let active = true;
    api.listBlueprintRuns()
      .then((list) => { if (active) setRuns(Object.fromEntries(list.filter((r) => r.host_id && isOpenRun(r)).map((r) => [r.host_id as string, r]))); })
      .catch(() => { if (active) setRuns({}); });
    return () => { active = false; };
  }, [visible]);
  return runs;
}

/** "Set up from a blueprint" on the hosts page. Not there while blueprints are switched off (the page is what it was before R20). */
export function BlueprintHostAction() {
  const { t } = useLanguage();
  const { visible } = useBlueprintNav();
  const mayDeploy = useCan("policy.deploy");
  const mayManage = useCan("hosts.manage");
  const mayStart = mayDeploy && mayManage;
  if (!visible) return null;
  return mayStart
    ? <Button variant="outline" href="/blueprints/run/new"><Rocket size={16} aria-hidden="true" />{t("blueprints.hostAction")}</Button>
    : <Button variant="outline" disabled title={t("blueprints.noRight")}><Rocket size={16} aria-hidden="true" />{t("blueprints.hostAction")}</Button>;
}

/** The mark next to a host whose set-up is still open. */
export function BlueprintRunBadge({ run }: { run: BlueprintRun | undefined }) {
  const { t } = useLanguage();
  if (!run) return null;
  return (
    <Link href={`/blueprints/run/${run.id}`} className="inline-flex" title={t("blueprints.openRun.title", { blueprint: run.blueprint_name })}>
      <Badge tone="warning">{t("blueprints.openRun.badge")}</Badge>
    </Link>
  );
}

/** On the page of a host: "Set-up from blueprint X is open: continue". */
export function BlueprintRunHint({ hostId }: { hostId: string }) {
  const { t } = useLanguage();
  const run = useOpenBlueprintRuns()[hostId];
  if (!run) return null;
  return (
    <p role="status" className="mb-4 flex flex-wrap items-center gap-2 rounded-lg border border-[rgb(var(--tone-warning-border))] bg-[rgb(var(--tone-warning-bg))] p-3 text-sm text-[rgb(var(--tone-warning-text))]">
      <span>{t("blueprints.openRun.hint", { blueprint: run.blueprint_name })}</span>
      <Link href={`/blueprints/run/${run.id}`} className="font-medium underline">{t("blueprints.openRun.continue")}</Link>
    </p>
  );
}
