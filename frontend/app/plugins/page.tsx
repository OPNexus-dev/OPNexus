"use client";

// Plugins (1.46, package P2): which plugins are installed on which firewall and how the nodes of an HA pair differ. The matrix only reads; the jobs (1.47, B-4)
// install, remove, lock and unlock plugins, started from the matrix. Two pages: the matrix (/plugins) and the jobs (/plugins/jobs, which re-exports this one).
// The state of the intrusion detection lives under Monitoring › IDS/IPS (/ids); old links (?tab=jobs, ?tab=ids) are sent on by lib/subpages.ts.
import { useLanguage } from "@/components/LanguageProvider";
import { CataloguePicker } from "@/components/plugins/CataloguePicker";
import { FleetJobDialog } from "@/components/plugins/FleetJobDialog";
import { JobsPanel } from "@/components/plugins/JobsPanel";
import { PluginsPanel } from "@/components/plugins/PluginsPanel";
import { useMissingPermission } from "@/components/ui/PermissionLock";
import { Button } from "@/components/ui/Button";
import { PageHeader } from "@/components/ui/PageHeader";
import { AreaNav } from "@/components/AreaNav";
import { api } from "@/lib/api";
import { areaViewOf } from "@/lib/subpages";
import { formatDateTime } from "@/lib/format";
import { PluginFleet, PluginJob, PluginJobAction, isLiveJob, lastRead } from "@/lib/plugins";
import { RefreshCw } from "lucide-react";
import { usePathname, useRouter } from "next/navigation";
import { useCallback, useEffect, useState } from "react";

// the job that was started here and has not ended: kept across the two pages (and a reload), so that the matrix is read again when it has
const WATCH_KEY = "opnexus.plugins.watching";
const storedWatch = () => { try { return window.sessionStorage.getItem(WATCH_KEY); } catch { return null; } };
const storeWatch = (id: string | null) => { try { if (id) window.sessionStorage.setItem(WATCH_KEY, id); else window.sessionStorage.removeItem(WATCH_KEY); } catch { /* private mode: the reload button stays */ } };

interface JobRequest { plugin: string; action: PluginJobAction; hostIds: string[]; suggestedHostIds?: string[] }
const JOB_POLL_MS = 5000;

export default function PluginsPage() {
  const { t, locale } = useLanguage();
  const router = useRouter();
  const tab = areaViewOf("plugins", usePathname()) === "jobs" ? "jobs" : "plugins";
  const [watching, setWatching] = useState<string | null>(null);
  const [plugins, setPlugins] = useState<PluginFleet | null>(null);
  const [pluginsError, setPluginsError] = useState(false);
  const [busy, setBusy] = useState(false);
  const [request, setRequest] = useState<JobRequest | null>(null);
  const [picking, setPicking] = useState(false);
  const [highlight, setHighlight] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const lacksPlan = useMissingPermission("maintenance.plan");
  const lacksExecute = useMissingPermission("maintenance.execute");      // a job is started in the same dialog

  const load = useCallback(async (fresh: boolean) => {
    setBusy(true);
    await api.getPluginFleet(undefined, fresh).then((r) => { setPlugins(r); setPluginsError(false); }).catch(() => setPluginsError(true));
    setBusy(false);
  }, []);

  useEffect(() => { void load(false); }, [load]);
  // a link such as /plugins/jobs?job=<id> (the dashboard, the search) marks the job
  useEffect(() => {
    setHighlight(new URLSearchParams(window.location.search).get("job"));
    setWatching(storedWatch());
  }, []);

  // The jobs run on in the background: the matrix is read again when the job that was just started has ended (it said "Lock on 2 firewalls" without the locks until somebody
  // pressed "Read again"), and whenever the person comes back to the matrix tab.
  useEffect(() => {
    if (!watching) return;
    let stopped = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const tick = async () => {
      let running = true;
      try { running = (await api.listPluginJobs()).jobs.some((j) => j.id === watching && isLiveJob(j)); } catch { /* ask again */ }
      if (stopped) return;
      if (!running) { storeWatch(null); setWatching(null); setReloadKey((k) => k + 1); void load(true); return; }
      timer = setTimeout(() => void tick(), JOB_POLL_MS);
    };
    timer = setTimeout(() => void tick(), JOB_POLL_MS);
    return () => { stopped = true; if (timer) clearTimeout(timer); };
  }, [watching, load]);

  function jobDone(job: PluginJob | null) {
    setRequest(null);
    if (job && (isLiveJob(job) || job.status === "paused")) { storeWatch(job.id); setWatching(job.id); }
    setReloadKey((k) => k + 1);
    void load(true);
    if (!job) return;
    setHighlight(job.id);
    router.push(`/plugins/jobs?job=${encodeURIComponent(job.id)}`);      // on the jobs page already: only the mark moves
  }

  const read = lastRead(plugins);

  return (
    <div>
      <PageHeader
        title={t("plugins.title")}
        info={t("plugins.info")}
        actions={<>
          {read && <span className="text-xs text-slate-500" data-testid="plugins-last-read">{watching ? t("plugins.rereadAfterJob") : t("plugins.lastRead", { time: formatDateTime(read, locale) })}</span>}
          <Button variant="outline" loading={busy} onClick={() => void load(true)}><RefreshCw size={15} aria-hidden="true" />{t("plugins.refresh")}</Button>
        </>}
        tabs={<AreaNav area="plugins" active={tab} />}
      />
      {tab === "plugins" && (
        <PluginsPanel
          fleet={plugins}
          error={pluginsError}
          jobs={{ onJob: setRequest, onCatalogue: () => setPicking(true), lacks: lacksPlan ?? lacksExecute }}
        />
      )}
      {tab === "jobs" && <JobsPanel highlightJobId={highlight} reloadKey={reloadKey} />}
      {picking && plugins && (
        <CataloguePicker
          hostIds={plugins.hosts.filter((h) => h.status === "ok").map((h) => h.host_id)}
          onClose={() => setPicking(false)}
          onPick={(plugin, hostIds) => { setPicking(false); setRequest({ plugin, action: "install", hostIds }); }}
        />
      )}
      {request && plugins && (
        <FleetJobDialog plugin={request.plugin} action={request.action} hosts={plugins.hosts} initialHostIds={request.hostIds} suggestedHostIds={request.suggestedHostIds} onClose={() => setRequest(null)} onDone={jobDone} />
      )}
    </div>
  );
}
