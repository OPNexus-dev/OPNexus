"use client";

// IDS/IPS roll-outs in waves (1.47, B-3b): the roll-outs of profiles over several firewalls, newest first, and the one that is selected with its waves, the check of
// every firewall and the next step. A roll-out that moves is asked again every few seconds (also while it is being stopped); one that stands still is not.
import { formatDateTime } from "@/lib/format";
import { IdsRolloutDetail } from "@/components/ids/IdsRolloutDetail";
import { IdsSubNav } from "@/components/ids/IdsSubNav";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { EmptyState } from "@/components/ui/EmptyState";
import { Loading } from "@/components/ui/Loading";
import { PageHeader } from "@/components/ui/PageHeader";
import { api } from "@/lib/api";
import { IdsRolloutView, isLiveIdsRollout, rolloutTone } from "@/lib/idsRollout";
import { Layers } from "lucide-react";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useRef, useState } from "react";
import { usePollWhile } from "@/lib/usePollWhile";

const POLL_MS = 5000;

function Rollouts() {
  const { t, errorMessage, locale } = useLanguage();
  const router = useRouter();
  const wanted = useSearchParams()?.get("job") ?? null;
  const [jobs, setJobs] = useState<IdsRolloutView[] | null>(null);
  const [selected, setSelected] = useState<string | null>(wanted);
  const [error, setError] = useState<string | null>(null);
  const fail = useRef(errorMessage);
  fail.current = errorMessage;

  const load = useCallback(async () => {
    try {
      const out = await api.listIdsRollouts();
      setJobs([...out.jobs].sort((a, b) => b.created_at.localeCompare(a.created_at)));
      setError(null);
    } catch (e) { setError(fail.current(e, "ids.rollout.loadFailed")); }
  }, []);

  useEffect(() => { void load(); }, [load]);
  useEffect(() => { if (wanted) setSelected(wanted); }, [wanted]);
  // A failed read does not end the poll (RV15a H4); it also tries again when the very first read failed.
  usePollWhile(!!error || !!jobs?.some(isLiveIdsRollout), load, POLL_MS);

  const current = jobs?.find((j) => j.id === selected) ?? jobs?.[0] ?? null;
  const choose = (id: string) => { setSelected(id); router.replace(`/ids/rollouts?job=${id}`); };
  return (
    <div>
      <PageHeader title={t("ids.title")} info={t("ids.rollout.info")} tabs={<IdsSubNav active="rollouts" />} />
      {error && <p role="alert" className="mb-4 rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
      {!jobs && !error && <Loading>{t("common.loading")}</Loading>}
      {jobs && jobs.length === 0 && <EmptyState icon={Layers} title={t("ids.rollout.empty")} description={t("ids.rollout.emptyDescription")} />}
      {jobs && jobs.length > 0 && (
        <div className="grid gap-4 lg:grid-cols-[18rem_1fr]">
          <ul className="space-y-2" aria-label={t("ids.rollout.listLabel")} data-testid="ids-rollout-list">
            {jobs.map((job) => (
              <li key={job.id}>
                <button type="button" onClick={() => choose(job.id)} aria-pressed={current?.id === job.id} data-testid={`ids-rollout-pick-${job.id}`}
                  className={`w-full rounded-xl border p-3 text-left text-sm ${current?.id === job.id ? "border-brand-500 ring-1 ring-brand-500" : "border-slate-200 hover:bg-slate-50"}`}>
                  <span className="flex flex-wrap items-center gap-2"><span className="font-medium text-slate-900">{job.profile_name}</span><Badge tone={rolloutTone(job.status)}>{t(`ids.rollout.status.${job.status}`)}</Badge></span>
                  <span className="mt-1 block text-xs text-slate-500">{formatDateTime(job.created_at, locale)} · {t("ids.rollout.firewalls", { count: job.items.length })}</span>
                </button>
              </li>
            ))}
          </ul>
          {current && <IdsRolloutDetail key={current.id} job={current} onChanged={() => void load()} onDeleted={() => { setSelected(null); router.replace("/ids/rollouts"); void load(); }} />}
        </div>
      )}
    </div>
  );
}

export default function IdsRolloutsPage() {
  return <Suspense fallback={null}><Rollouts /></Suspense>;
}
