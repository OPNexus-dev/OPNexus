"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { api, DeviceGroup, Host } from "@/lib/api";
import { useLanguage } from "@/components/LanguageProvider";
import { useReadOnlyFor } from "@/lib/useReadOnly";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { FieldGroup, Input } from "@/components/ui/Field";
import { FormError } from "@/components/ui/FormError";
import { Loading } from "@/components/ui/Loading";
import { PageHeader } from "@/components/ui/PageHeader";

export default function BlocklistSetupPage() {
  const { t, errorMessage } = useLanguage();
  const router = useRouter();
  const readOnly = useReadOnlyFor("policy.write");
  const [hosts, setHosts] = useState<Host[] | null>(null);   // null: not read yet
  const [groups, setGroups] = useState<DeviceGroup[]>([]);
  const [hostIds, setHostIds] = useState<string[]>([]);
  const [groupIds, setGroupIds] = useState<string[]>([]);
  const [iface, setIface] = useState("wan");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([api.listHosts(), api.listGroups()])
      .then(([hostList, groupList]) => { setHosts(hostList); setGroups(groupList); })
      .catch((e) => setError(errorMessage(e, "blocklist.loadFailed")));
  }, [errorMessage]);

  const toggle = (list: string[], id: string) => (list.includes(id) ? list.filter((x) => x !== id) : [...list, id]);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.setupBlocklist({ interface: iface.trim(), target_host_ids: hostIds, target_group_ids: groupIds });
      router.push("/blocklist/firewalls");
    } catch (err) {
      setError(errorMessage(err, "blocklist.setupFailed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="max-w-xl">
      <PageHeader title={t("blocklist.setUp")} info={t("blocklist.setupInfo")} back={{ href: "/blocklist", label: t("blocklist.title") }} />
      <Card className="p-5">
        <form onSubmit={submit} className="space-y-4">
          <FormError error={error} />
          {groups.length > 0 && (
            <FieldGroup label={t("rules.deviceGroups")}>
              <div className="space-y-1.5 rounded-lg border border-slate-200 p-3">
                {groups.map((group) => (
                  <label key={group.id} className="flex items-center gap-2 text-sm">
                    <input type="checkbox" checked={groupIds.includes(group.id)} onChange={() => setGroupIds((ids) => toggle(ids, group.id))} />
                    {t("rules.groupHosts", { name: group.name, count: group.host_ids.length })}
                  </label>
                ))}
              </div>
            </FieldGroup>
          )}
          <FieldGroup label={t("blocklist.firewalls")}>
            <div className="max-h-64 space-y-1.5 overflow-y-auto rounded-lg border border-slate-200 p-3">
              {hosts === null && !error && <Loading className="py-1">{t("common.loading")}</Loading>}
              {hosts?.length === 0 && <p className="text-sm text-slate-500">{t("rules.noHosts")}</p>}
              {hosts?.map((host) => (
                <label key={host.id} className="flex items-center gap-2 text-sm">
                  <input type="checkbox" checked={hostIds.includes(host.id)} onChange={() => setHostIds((ids) => toggle(ids, host.id))} />
                  {host.name}
                </label>
              ))}
            </div>
          </FieldGroup>
          <FieldGroup label={t("blocklist.interface")} hint={t("blocklist.interfaceHint")}>
            <Input required value={iface} maxLength={64} onChange={(e) => setIface(e.target.value)} />
          </FieldGroup>
          <div className="flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={() => router.push("/blocklist")}>{t("common.cancel")}</Button>
            <Button type="submit" loading={busy} disabled={readOnly || !iface.trim() || hostIds.length + groupIds.length === 0}>{t("blocklist.setUp")}</Button>
          </div>
        </form>
      </Card>
    </div>
  );
}
