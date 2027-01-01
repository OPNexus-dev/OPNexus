"use client";

// A new test profile in three steps with their own addresses: interface, targets, trial. This layout keeps the entries;
// after a reload it starts at the first step again.
import { usePathname, useRouter } from "next/navigation";
import { ReactNode, useEffect, useState } from "react";
import { Card } from "@/components/ui/Card";
import { Loading } from "@/components/ui/Loading";
import { useLanguage } from "@/components/LanguageProvider";
import { useReadOnlyFor } from "@/lib/useReadOnly";
import { api, GuardedChangeProfile, Host } from "@/lib/api";
import { GC_ROOT } from "@/lib/guardedChangeSubpages";
import { PROFILE_STEPS, ProfileForm, ProfileStep } from "@/components/guarded-change/Profiles";
import { HostPicker, queryParam, useHostChoice } from "@/components/guarded-change/pages";

export default function NewTestLayout({ children }: { children: ReactNode }) {
  const { t, errorMessage } = useLanguage();
  const router = useRouter();
  const last = (usePathname() ?? "").split("/").filter(Boolean).pop() ?? "interface";
  const step: ProfileStep = (PROFILE_STEPS as readonly string[]).includes(last) ? last as ProfileStep : "interface";
  const readOnly = useReadOnlyFor("guarded_change.write");
  // `fixed`: the address names the firewall (?host= or the profile to copy); without it the page offers the choice itself
  const [start, setStart] = useState<{ hosts: Host[]; copy: GuardedChangeProfile | null; wanted: string | null; fixed: boolean } | null | undefined>(undefined);
  const [error, setError] = useState<string | null>(null);
  const { hostId, search, pick } = useHostChoice(start?.hosts ?? null, start?.wanted);
  const host = start?.hosts.find(h => h.id === hostId);
  const address = (s: string, id = hostId) => `${GC_ROOT}/tests/new/${s}${id ? `?host=${id}` : ""}`;
  useEffect(() => {
    const want = queryParam("host"), copy = queryParam("copy");
    if (step !== "interface") router.replace(`${GC_ROOT}/tests/new/interface${window.location.search}`);
    Promise.all([api.listHosts(), copy ? api.guardedChangeProfiles() : Promise.resolve([] as GuardedChangeProfile[])])
      .then(([hosts, profiles]) => {
        const source = profiles.find(p => p.id === copy) ?? null;
        const wanted = source?.host_id ?? want;
        setStart(hosts.length ? { hosts, copy: source, wanted, fixed: hosts.some(h => h.id === wanted) } : null);
      }).catch(e => { setStart(null); setError(errorMessage(e, "guarded_change.loadFailed")); });
  }, []);
  const back = () => router.push(`${GC_ROOT}/tests${hostId ? `?host=${hostId}` : ""}`);
  if (start === undefined) return <Loading className="py-8">{t("guarded_change.loading")}</Loading>;
  return <div className="space-y-4">
    {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
    {start && <>
      <h2 className="text-lg font-semibold text-slate-800">{t("guarded_change.newProfile")}{host && ` · ${host.name}`}</h2>
      {!start.fixed && <HostPicker hosts={start.hosts} value={hostId} search={search} onChange={id => { pick(id); router.replace(address("interface", id)); }} />}
      {host && <Card className="p-4"><ProfileForm key={host.id} hostId={host.id} profile={start.copy} copy={!!start.copy} readOnly={readOnly}
        step={step} onStep={s => router.push(address(s))} onClose={back} onSaved={back} /></Card>}
    </>}
    {children}
  </div>;
}
