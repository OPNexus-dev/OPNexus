"use client";

import { LoadError } from "@/components/ui/LoadError";
import { Copy, Pencil, Plus, Rocket, Trash2 } from "lucide-react";
import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { useConfirm } from "@/components/ui/Confirm";
import { Column, DataTable } from "@/components/ui/DataTable";
import { EmptyState } from "@/components/ui/EmptyState";
import { Loading } from "@/components/ui/Loading";
import { PageHeader } from "@/components/ui/PageHeader";
import { useToast } from "@/components/ui/Toast";
import { api } from "@/lib/api";
import { Blueprint, BlueprintRun, isOpenRun } from "@/lib/blueprints";
import { useBlueprintNav } from "@/lib/blueprintNav";
import { useCan, usePermissions } from "@/lib/usePermissions";

const STALE_DRAFT_DAYS = 30;

export default function BlueprintsPage() {
  const { t, errorMessage, locale } = useLanguage();
  const toast = useToast();
  const confirmAction = useConfirm();
  const held = usePermissions();
  const { enabled, loaded } = useBlueprintNav();
  const mayWrite = useCan("policy.write");
  const mayDeploy = useCan("policy.deploy");
  const mayManage = useCan("hosts.manage");
  const mayStart = mayDeploy && mayManage;
  // Nothing is asked before the permissions are known: an account that may not read policies would only get a refusal.
  const allowed: boolean | null = !held.loaded ? null : !held.known || held.permissions.has("policy.read");

  const [rows, setRows] = useState<Blueprint[] | null>(null);
  const [runs, setRuns] = useState<BlueprintRun[]>([]);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      setRows(await api.listBlueprints());
      setError("");
    } catch (e) {
      setError(errorMessage(e, "blueprints.list.loadFailed"));
      setRows((prev) => prev ?? []);
    }
    api.listBlueprintRuns().then((list) => setRuns(list.filter(isOpenRun))).catch(() => setRuns([]));
  }, [errorMessage]);

  useEffect(() => { if (allowed) void load(); }, [allowed, load]);

  async function remove(row: Blueprint) {
    if (!(await confirmAction(t("blueprints.list.deleteConfirm", { name: row.name }), { danger: true, confirmLabel: t("common.delete") }))) return;
    try {
      await api.deleteBlueprint(row.id);
      toast.show(t("blueprints.list.deleted", { name: row.name }), "success");
      await load();
    } catch (e) {
      // The guard messages of the server ("a set-up from this blueprint is still open") are the explanation.
      toast.show(errorMessage(e, "common.deleteFailed"), "danger");
    }
  }

  const columns: Column<Blueprint>[] = useMemo(() => [
    {
      key: "name", header: t("blueprints.col.name"), priority: "primary", isTitle: true, sortable: true, sortValue: (r) => r.name,
      cell: (r) => <Link href={`/blueprints/${r.id}`} className="break-words font-medium text-brand-700 hover:underline">{r.name}</Link>,
    },
    {
      key: "groups", header: t("blueprints.col.groups"), priority: "high",
      cell: (r) => r.groups.length ? <span className="flex flex-wrap gap-1">{r.groups.map((g) => <Badge key={g.id} tone="neutral">{g.name}</Badge>)}</span> : <span className="text-slate-400">—</span>,
    },
    {
      key: "hierarchy", header: t("blueprints.col.hierarchy"), priority: "medium",
      cell: (r) => r.hierarchy_group_name ? <Badge tone="info">{r.hierarchy_group_name}</Badge> : <span className="text-slate-400">—</span>,
    },
    { key: "description", header: t("blueprints.col.description"), priority: "low", cell: (r) => <span className="line-clamp-2 break-words text-slate-600">{r.description || "—"}</span> },
    {
      key: "updated", header: t("blueprints.col.updated"), priority: "medium", sortable: true, sortValue: (r) => new Date(r.updated_at).getTime(),
      cell: (r) => <span className="whitespace-nowrap text-slate-600">{new Date(r.updated_at).toLocaleDateString(locale)}</span>,
    },
  ], [t, locale]);

  const stale = (run: BlueprintRun) => run.status === "draft" && Date.now() - new Date(run.created_at).getTime() > STALE_DRAFT_DAYS * 24 * 3600 * 1000;

  if (allowed === null) return <div><PageHeader title={t("nav.items.blueprints")} /><Loading>{t("common.loading")}</Loading></div>;
  if (!allowed) {
    return (
      <div>
        <PageHeader title={t("nav.items.blueprints")} />
        <EmptyState icon={Copy} title={t("blueprints.forbidden")} description={t("blueprints.forbiddenHint")} />
      </div>
    );
  }

  return (
    <div>
      <PageHeader
        title={t("nav.items.blueprints")}
        info={t("blueprints.info")}
        actions={
          <>
            {mayStart
              ? <Button variant="outline" href="/blueprints/run/new"><Rocket size={16} aria-hidden="true" />{t("blueprints.setup")}</Button>
              : <Button variant="outline" disabled title={t("blueprints.noRight")}><Rocket size={16} aria-hidden="true" />{t("blueprints.setup")}</Button>}
            {mayWrite
              ? <Button href="/blueprints/new"><Plus size={16} aria-hidden="true" />{t("blueprints.new")}</Button>
              : <Button disabled title={t("blueprints.noRight")}><Plus size={16} aria-hidden="true" />{t("blueprints.new")}</Button>}
          </>
        }
      />
      {loaded && !enabled && (
        <p role="status" className="mb-4 rounded-lg bg-slate-50 p-3 text-sm text-slate-600">
          {t("blueprints.switchedOff")} <Link href="/settings/features" className="font-medium text-brand-700 underline">{t("blueprints.switchedOffLink")}</Link>
        </p>
      )}
      {error && <LoadError message={error} onRetry={() => void load()} />}
      {rows === null ? <Loading>{t("common.loading")}</Loading> : (
        <DataTable
          label={t("blueprints.list.tableLabel")}
          rows={rows}
          rowKey={(r) => r.id}
          columns={columns}
          visibleActions={2}
          actions={(r) => [
            { key: "setup", label: t("blueprints.setup"), icon: Rocket, href: `/blueprints/run/new?blueprint=${r.id}`, disabled: !mayStart },
            { key: "edit", label: t("blueprints.edit"), icon: Pencil, href: `/blueprints/${r.id}` },
            { key: "delete", label: t("common.delete"), icon: Trash2, tone: "danger", onSelect: () => void remove(r), disabled: !mayWrite },
          ]}
          empty={<EmptyState icon={Copy} title={t("blueprints.list.empty")} description={t("blueprints.list.emptyHint")} />}
        />
      )}

      {runs.length > 0 && (
        <section aria-labelledby="bp-open-runs" className="mt-8 space-y-2">
          <h2 id="bp-open-runs" className="text-lg font-semibold text-slate-900">{t("blueprints.list.openRuns")}</h2>
          <Card className="divide-y divide-slate-100">
            {runs.map((run) => (
              <div key={run.id} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-3 text-sm">
                <span className="font-medium text-slate-900">{run.host_name}</span>
                <span className="text-slate-500">{run.blueprint_name}</span>
                <Badge tone="warning">{t(`blueprints.status.${run.status}`)}</Badge>
                {stale(run) && <Badge tone="neutral">{t("blueprints.list.stale", { days: STALE_DRAFT_DAYS })}</Badge>}
                <Link href={`/blueprints/run/${run.id}`} className="ml-auto font-medium text-brand-700 underline">{t("blueprints.openRun.continue")}</Link>
              </div>
            ))}
          </Card>
        </section>
      )}
    </div>
  );
}
