"use client";

// IDS/IPS (1.47, B-3), overview: the state of Suricata on every firewall (read only, from the plugin inventory), which profile each firewall follows and the
// rollouts that still wait for a confirmation. Writing happens on the profile pages.
import { IdsSubNav } from "@/components/ids/IdsSubNav";
import { useLanguage } from "@/components/LanguageProvider";
import { IdsPanel } from "@/components/plugins/IdsPanel";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { PageHeader } from "@/components/ui/PageHeader";
import { api, IdsProfile } from "@/lib/api";
import { deploymentTone } from "@/lib/ids";
import { IdsRolloutView, isLiveIdsRollout, rolloutTone } from "@/lib/idsRollout";
import { formatAgo } from "@/lib/wallboard";
import { IdsFleet, idsReadIsStale, lastRead } from "@/lib/plugins";
import { RefreshCw } from "lucide-react";
import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";

export default function IdsOverviewPage() {
  const { t, locale } = useLanguage();
  const [fleet, setFleet] = useState<IdsFleet | null>(null);
  const [fleetError, setFleetError] = useState(false);
  const [profiles, setProfiles] = useState<IdsProfile[] | null>(null);
  const [rollouts, setRollouts] = useState<IdsRolloutView[]>([]);
  const [busy, setBusy] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const autoRead = useRef(false);            // the page reads again by itself at most once per opening

  /** One read of everything the page shows; says whether the cached inventory it got is out of date. */
  const readAll = useCallback(async (fresh: boolean): Promise<boolean> => {
    const got: { fleet: IdsFleet | null; finish: string | null } = { fleet: null, finish: null };
    await Promise.all([
      api.getIdsFleet(undefined, fresh).then((r) => { got.fleet = r; setFleet(r); setFleetError(false); }).catch(() => setFleetError(true)),
      api.listIdsProfiles().then(setProfiles).catch(() => setProfiles([])),
      api.listIdsRollouts().then((r) => {
        setRollouts(r.jobs.filter(isLiveIdsRollout));
        got.finish = r.jobs.map((j) => j.finished_at).filter((v): v is string => !!v).sort().pop() ?? null;
      }).catch(() => setRollouts([])),
    ]);
    setNow(Date.now());
    return !fresh && idsReadIsStale(lastRead(got.fleet), got.finish, Date.now());
  }, []);
  const load = useCallback(async (fresh: boolean) => {
    setBusy(true);
    // The server keeps the inventory for a few minutes: when the cached read is older than the newest finished roll-out (or a few minutes old), read it again once (RV39).
    if (await readAll(fresh) && !autoRead.current) {
      autoRead.current = true;
      await readAll(true);
    }
    setBusy(false);
  }, [readAll]);
  useEffect(() => { void load(false); }, [load]);
  const read = lastRead(fleet);

  const waiting = (profiles ?? []).flatMap((p) => p.deployments.filter((d) => d.status === "pending" || d.status === "error" || d.status === "revert_failed").map((d) => ({ profile: p, deployment: d })));
  return (
    <div>
      <PageHeader
        title={t("ids.title")} info={t("ids.info")}
        actions={<Button variant="outline" loading={busy} onClick={() => void load(true)}><RefreshCw size={15} aria-hidden="true" />{t("plugins.refresh")}</Button>}
        tabs={<IdsSubNav active="overview" />}
      />
      <div className="space-y-6">
        {read && <p className="text-xs text-slate-500" data-testid="ids-last-read">{t("ids.overview.lastRead", { age: formatAgo(read, now, t, locale) })}</p>}
        <IdsPanel fleet={fleet} error={fleetError} />
        <Card className="p-5" data-testid="ids-open">
          <h2 className="mb-3 font-medium text-slate-900">{t("ids.overview.open")}</h2>
          {waiting.length === 0 && rollouts.length === 0 ? <p className="text-sm text-slate-500">{t("ids.overview.noneOpen")}</p> : (
            <ul className="space-y-2">
              {rollouts.map((job) => (
                <li key={job.id} className="flex flex-wrap items-center gap-2 text-sm" data-testid={`ids-open-rollout-${job.id}`}>
                  <Link className="text-sky-700 underline" href={`/ids/rollouts?job=${job.id}`}>{job.profile_name}</Link>
                  <span>{t("ids.rollout.firewalls", { count: job.items.length })}</span>
                  <Badge tone={rolloutTone(job.status)}>{t(`ids.rollout.status.${job.status}`)}</Badge>
                </li>
              ))}
              {waiting.map(({ profile, deployment }) => (
              <li key={`${profile.id}:${deployment.host_id}`} className="flex flex-wrap items-center gap-2 text-sm">
                <Link className="text-sky-700 underline" href={`/ids/profiles/${profile.id}`}>{profile.name}</Link>
                <span>{deployment.host_name}</span>
                <Badge tone={deploymentTone(deployment)}>{t(`ids.deployments.state.${deployment.status === "pending" ? (deployment.observe_state === "passed" ? "passed" : "watching") : deployment.status}`)}</Badge>
              </li>
            ))}
            </ul>
          )}
        </Card>
      </div>
    </div>
  );
}
