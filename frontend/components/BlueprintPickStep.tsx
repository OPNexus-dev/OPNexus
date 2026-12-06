"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { ObjectCounts } from "@/components/BlueprintSchemaEditor";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { EmptyState } from "@/components/ui/EmptyState";
import { Loading } from "@/components/ui/Loading";
import { api, Host } from "@/lib/api";
import { Blueprint, BlueprintRun, BlueprintSchema } from "@/lib/blueprints";
import { useCan } from "@/lib/usePermissions";

/**
 * Step 2: which blueprint. Each one is a radio with a short picture of what it brings (objects per kind, variables, roles); choosing one and
 * continuing creates the run (status draft) for this host. An open run for the same host is not replaced: the server says so and the page points to it.
 */
export function BlueprintPickStep({ host, preselect, onRun }: { host: Pick<Host, "id" | "name">; preselect: string | null; onRun: (run: BlueprintRun) => void }) {
  const { t, errorMessage } = useLanguage();
  const mayWrite = useCan("policy.write");
  const [list, setList] = useState<Blueprint[] | null>(null);
  const [chosen, setChosen] = useState(preselect ?? "");
  const [schema, setSchema] = useState<BlueprintSchema | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [openRun, setOpenRun] = useState<BlueprintRun | null>(null);

  useEffect(() => { api.listBlueprints().then(setList).catch((e) => { setList([]); setError(errorMessage(e, "blueprints.list.loadFailed")); }); }, [errorMessage]);

  useEffect(() => {
    setSchema(null);
    if (!chosen) return;
    let active = true;
    api.getBlueprintSchema(chosen).then((s) => { if (active) setSchema(s); }).catch(() => { if (active) setSchema(null); });
    return () => { active = false; };
  }, [chosen]);

  async function create() {
    setBusy(true);
    setError("");
    setOpenRun(null);
    try {
      onRun(await api.createBlueprintRun(host.id, chosen));
    } catch (e) {
      setError(errorMessage(e, "blueprints.pick.createFailed"));
      if ((e as { code?: string } | null)?.code === "BLUEPRINT_RUN_ACTIVE") {
        api.listBlueprintRuns().then((runs) => setOpenRun(runs.find((r) => r.host_id === host.id && ["draft", "ready", "running", "awaiting_confirm", "verifying"].includes(r.status)) ?? null)).catch(() => {});
      }
    } finally {
      setBusy(false);
    }
  }

  if (list === null) return <Loading>{t("common.loading")}</Loading>;
  if (list.length === 0) {
    return <EmptyState title={t("blueprints.pick.none")} description={t("blueprints.pick.noneHint")} action={mayWrite ? <Button href="/blueprints/new" variant="outline">{t("blueprints.new")}</Button> : undefined} />;
  }
  const vars = schema?.variables ?? [];
  return (
    <div className="space-y-5">
      <p className="text-sm text-slate-600">{t("blueprints.pick.intro", { host: host.name })}</p>
      <fieldset className="space-y-2">
        <legend className="sr-only">{t("blueprints.pick.legend")}</legend>
        {list.map((bp) => (
          <label key={bp.id} className={`flex cursor-pointer items-start gap-3 rounded-xl border p-3 text-sm ${chosen === bp.id ? "border-brand-500 bg-brand-50" : "border-slate-200 hover:bg-slate-50"}`}>
            <input type="radio" name="blueprint" className="mt-1" value={bp.id} checked={chosen === bp.id} onChange={() => setChosen(bp.id)} />
            <span className="min-w-0 space-y-1">
              <span className="block font-medium text-slate-900">{bp.name}</span>
              {bp.description && <span className="block break-words text-slate-600">{bp.description}</span>}
              {chosen === bp.id && schema && (
                <span className="block space-y-1 pt-1">
                  <ObjectCounts schema={schema} />
                  <span className="flex flex-wrap items-center gap-1.5">
                    <span className="text-xs text-slate-500">{t("blueprints.pick.needs")}</span>
                    {vars.length === 0 && <span className="text-xs text-slate-500">{t("blueprints.pick.needsNothing")}</span>}
                    {vars.map((v) => <Badge key={v.name} tone={v.role ? "info" : "neutral"}>{v.name}{v.role && !v.required ? "?" : ""}</Badge>)}
                  </span>
                </span>
              )}
            </span>
          </label>
        ))}
      </fieldset>
      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
      {openRun && <p className="text-sm"><Link href={`/blueprints/run/${openRun.id}`} className="font-medium text-brand-700 underline">{t("blueprints.openRun.continue")}</Link></p>}
      <Button type="button" disabled={!chosen || !mayWrite} loading={busy} onClick={() => void create()}>{t("blueprints.pick.continue")}</Button>
    </div>
  );
}
