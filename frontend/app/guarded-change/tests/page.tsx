"use client";

// Test profiles of one firewall.
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { Card } from "@/components/ui/Card";
import { Loading } from "@/components/ui/Loading";
import { useLanguage } from "@/components/LanguageProvider";
import { useReadOnlyFor } from "@/lib/useReadOnly";
import { api, GuardedChangeProfile, Host } from "@/lib/api";
import { GC_ROOT, newTestHref, testHref } from "@/lib/guardedChangeSubpages";
import { ProfilesTab } from "@/components/guarded-change/Profiles";
import { HostPicker, useHostChoice } from "@/components/guarded-change/pages";

export default function TestsPage() {
  const { t, errorMessage } = useLanguage();
  const router = useRouter();
  const readOnly = useReadOnlyFor("guarded_change.write");
  const [hosts, setHosts] = useState<Host[] | null>(null);
  const { hostId, search, pick } = useHostChoice(hosts);
  const [profiles, setProfiles] = useState<GuardedChangeProfile[]>([]);
  const [error, setError] = useState<string | null>(null);
  const load = () => api.guardedChangeProfiles().then(setProfiles).catch(e => setError(errorMessage(e, "guarded_change.loadFailed")));
  useEffect(() => {
    api.listHosts().then(setHosts)
      .catch(e => { setHosts([]); setError(errorMessage(e, "guarded_change.loadFailed")); });
    load();
  }, []);
  if (!hosts) return <Loading className="py-8">{t("guarded_change.loading")}</Loading>;
  return <div className="space-y-4">
    {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
    <HostPicker hosts={hosts} value={hostId} search={search} onChange={id => { pick(id); router.replace(`${GC_ROOT}/tests?host=${id}`); }} />
    {hostId && <Card className="p-4"><ProfilesTab hostId={hostId} profiles={profiles.filter(p => p.host_id === hostId)} readOnly={readOnly} onChanged={load}
      onNew={() => router.push(newTestHref(hostId))} onEdit={(p, copy) => router.push(copy ? `${newTestHref(hostId)}&copy=${p.id}` : testHref(p.id))} /></Card>}
  </div>;
}
