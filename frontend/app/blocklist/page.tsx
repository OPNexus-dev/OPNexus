"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Ban, Plus, Unplug, Trash2 } from "lucide-react";
import { api, BlocklistEntry } from "@/lib/api";
import { useLanguage } from "@/components/LanguageProvider";
import { useCan } from "@/lib/usePermissions";
import { useReadOnlyFor } from "@/lib/useReadOnly";
import { BlocklistNav, useBlocklist } from "@/components/blocklist/shared";
import { RolloutBar } from "@/components/blocklist/RolloutBar";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { useConfirm } from "@/components/ui/Confirm";
import { EmptyState } from "@/components/ui/EmptyState";
import { FilterBar } from "@/components/ui/FilterBar";
import { Loading } from "@/components/ui/Loading";
import { PageHeader } from "@/components/ui/PageHeader";
import { useToast } from "@/components/ui/Toast";
import { Tooltip } from "@/components/ui/Tooltip";
import { WriteLock } from "@/components/ui/WriteLock";

export default function BlocklistPage() {
  const { t, errorMessage, locale } = useLanguage();
  const router = useRouter();
  const toast = useToast();
  const confirmAction = useConfirm();
  const readOnly = useReadOnlyFor("policy.write");
  const canDeploy = useCan("policy.deploy");
  const { data, error, load } = useBlocklist();
  const [search, setSearch] = useState("");
  const [failed, setFailed] = useState<string | null>(null);

  async function remove(entry: BlocklistEntry) {
    if (!(await confirmAction(t("blocklist.removeConfirm", { address: entry.address }), { danger: true }))) return;
    setFailed(null);
    try {
      await api.removeBlock(entry.id);
      toast.show(t("blocklist.removed", { address: entry.address }), "success");
      load();
    } catch (e) {
      setFailed(errorMessage(e, "common.deleteFailed"));
    }
  }

  async function endConnections(entry: BlocklistEntry) {
    if (!(await confirmAction(t("blocklist.endConfirm", { address: entry.address }), { danger: true }))) return;
    setFailed(null);
    try {
      const { hosts } = await api.endBlockedConnections(entry.address);
      const broken = hosts.filter((h) => h.error).map((h) => h.host_name);
      if (broken.length) setFailed(t("blocklist.endFailed", { hosts: broken.join(", ") }));
      else toast.show(t("blocklist.ended", { count: hosts.reduce((sum, h) => sum + (h.dropped ?? 0), 0) }), "success");
    } catch (e) {
      setFailed(errorMessage(e, "review.actionFailed"));
    }
  }

  const expiry = (entry: BlocklistEntry) => (entry.expires_at ? t("blocklist.until", { time: new Date(entry.expires_at).toLocaleString(locale) }) : t("blocklist.permanent"));
  const entries = (data?.entries ?? []).filter((e) => [e.address, e.reason, e.created_by].join(" ").toLowerCase().includes(search.toLowerCase()));
  const active = data?.hosts.filter((h) => h.enabled).length ?? 0;

  return (
    <div>
      <PageHeader
        title={t("blocklist.title")}
        info={t("blocklist.subtitle")}
        actions={data?.configured ? (
          <WriteLock permission="policy.write"><Button disabled={readOnly} onClick={() => router.push("/blocklist/new")}><Plus size={16} />{t("blocklist.add")}</Button></WriteLock>
        ) : undefined}
        tabs={data?.configured ? <BlocklistNav active="entries" /> : undefined}
      />
      {(error || failed) && <p role="alert" className="mb-3 text-sm text-red-700">{failed ?? error}</p>}
      {data === null && !error && <Card className="p-6"><Loading>{t("common.loading")}</Loading></Card>}
      {data && !data.configured && (
        <EmptyState icon={Ban} title={t("blocklist.notSetUp")} description={t("blocklist.notSetUpText")}
          action={<WriteLock permission="policy.write"><Button disabled={readOnly} onClick={() => router.push("/blocklist/setup")}>{t("blocklist.setUp")}</Button></WriteLock>} />
      )}
      {data?.configured && (
        <>
          <RolloutBar data={data} reload={load} />
          {data.entries.length > 5 && <FilterBar className="mb-4" search={{ value: search, onChange: setSearch, placeholder: t("blocklist.search"), label: t("blocklist.search") }} />}
          {data.entries.length === 0 && <EmptyState icon={Ban} title={t("blocklist.empty")} />}
          {entries.length > 0 && (
            <Card>
              <ul className="divide-y divide-slate-100">
                {entries.map((entry) => (
                  <li key={entry.id} className="flex flex-wrap items-center justify-between gap-3 p-4">
                    <div className="min-w-0">
                      <p className="break-all font-mono text-sm font-medium text-slate-900">{entry.address}</p>
                      <p className="break-words text-sm text-slate-600">{entry.reason}</p>
                      <p className="text-xs text-slate-500">{expiry(entry)} · {t("blocklist.activeOn", { active: entry.active_on, total: active })}{entry.created_by ? ` · ${entry.created_by}` : ""}</p>
                    </div>
                    <div className="flex shrink-0 gap-2">
                      {entry.active_on > 0 && (
                        <WriteLock permission="policy.deploy"><Tooltip content={t("blocklist.endHint")}>
                          <Button variant="outline" disabled={!canDeploy} onClick={() => endConnections(entry)}><Unplug size={14} />{t("blocklist.end")}</Button>
                        </Tooltip></WriteLock>
                      )}
                      <WriteLock permission="policy.write"><Button variant="dangerSubtle" disabled={readOnly} onClick={() => remove(entry)}><Trash2 size={14} />{t("blocklist.remove")}</Button></WriteLock>
                    </div>
                  </li>
                ))}
              </ul>
            </Card>
          )}
        </>
      )}
    </div>
  );
}
