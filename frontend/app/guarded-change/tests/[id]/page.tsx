"use client";

// One test profile: look at it and change it.
import { useParams, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { Card } from "@/components/ui/Card";
import { Loading } from "@/components/ui/Loading";
import { useLanguage } from "@/components/LanguageProvider";
import { useReadOnlyFor } from "@/lib/useReadOnly";
import { api, GuardedChangeProfile } from "@/lib/api";
import { GC_ROOT } from "@/lib/guardedChangeSubpages";
import { ProfileForm } from "@/components/guarded-change/Profiles";

export default function TestPage() {
  const { t, errorMessage } = useLanguage();
  const router = useRouter();
  const id = String(useParams()?.id ?? "");
  const readOnly = useReadOnlyFor("guarded_change.write");
  const [profile, setProfile] = useState<GuardedChangeProfile | null | undefined>(undefined);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    api.guardedChangeProfiles().then(all => setProfile(all.find(p => p.id === id) ?? null))
      .catch(e => { setProfile(null); setError(errorMessage(e, "guarded_change.loadFailed")); });
  }, [id]);
  const back = () => router.push(`${GC_ROOT}/tests${profile ? `?host=${profile.host_id}` : ""}`);
  if (profile === undefined) return <Loading className="py-8">{t("guarded_change.loading")}</Loading>;
  return <div className="space-y-4">
    {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
    {profile ? <>
      <h2 className="break-words text-lg font-semibold text-slate-800">{profile.name}</h2>
      <Card className="p-4"><ProfileForm hostId={profile.host_id} profile={profile} readOnly={readOnly} onClose={back} onSaved={back} /></Card>
    </> : !error && <p className="text-sm text-slate-500">{t("guarded_change.basic.notFound")}</p>}
  </div>;
}
