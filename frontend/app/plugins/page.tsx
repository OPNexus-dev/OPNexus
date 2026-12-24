"use client";

// Plugins (1.46, package P2): which plugins are installed on which firewall and how the nodes of an HA pair differ. The matrix only reads; the jobs (1.47, B-4)
// install, remove, lock and unlock plugins, started from the matrix. The state of the intrusion detection lives under Monitoring › IDS/IPS (/ids); an old link
// /plugins?tab=ids is sent there (1.47, RV37).
import { useLanguage } from "@/components/LanguageProvider";
import { CataloguePicker } from "@/components/plugins/CataloguePicker";
import { FleetJobDialog } from "@/components/plugins/FleetJobDialog";
import { JobsPanel } from "@/components/plugins/JobsPanel";
import { PluginsPanel } from "@/components/plugins/PluginsPanel";
import { useMissingPermission } from "@/components/ui/PermissionLock";
import { Button } from "@/components/ui/Button";
import { PageHeader } from "@/components/ui/PageHeader";
import { Tabs } from "@/components/ui/Tabs";
import { api } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import { PluginFleet, PluginJob, PluginJobAction, isLiveJob, lastRead, pluginTabFromQuery } from "@/lib/plugins";
import { RefreshCw } from "lucide-react";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useLayoutEffect, useState } from "react";

type Tab = "plugins" | "jobs";
interface JobRequest { plugin: string; action: PluginJobAction; hostIds: string[]; suggestedHostIds?: string[] }
const JOB_POLL_MS = 5000;

export default function PluginsPage() {
  const { t, locale } = useLanguage();
  const router = useRouter();
  const [tab, setTab] = useState<Tab>("plugins");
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

  // the former IDS tab moved to Monitoring › IDS/IPS: an old link or bookmark (/plugins?tab=ids) goes there before the first paint, and nothing of this page is read
  const [leaving, setLeaving] = useState(false);
  useLayoutEffect(() => {
    if (new URLSearchParams(window.location.search).get("tab") === "ids") { setLeaving(true); router.replace("/ids"); }
  }, [router]);
  useEffect(() => {
    if (new URLSearchParams(window.location.search).get("tab") !== "ids") void load(false);
  }, [load]);

  // a link such as /plugins?tab=jobs&job=<id> (the dashboard, the search) opens the jobs and marks the job
  useEffect(() => {
    const query = new URLSearchParams(window.location.search);
    setTab(pluginTabFromQuery(query.get("tab")));
    setHighlight(query.get("job"));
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
      if (!running) { setWatching(null); setReloadKey((k) => k + 1); void load(true); return; }
      timer = setTimeout(() => void tick(), JOB_POLL_MS);
    };
    timer = setTimeout(() => void tick(), JOB_POLL_MS);
    return () => { stopped = true; if (timer) clearTimeout(timer); };
  }, [watching, load]);

  // the tab is part of the address: a reload or a shared link opens the same tab (?tab=jobs)
  function chooseTab(next: Tab) {
    setTab(next);
    const query = new URLSearchParams(window.location.search);
    if (next === "plugins") query.delete("tab"); else query.set("tab", next);
    const text = query.toString();
    window.history.replaceState(null, "", `${window.location.pathname}${text ? `?${text}` : ""}`);
    if (next === "plugins") void load(false);
  }

  function jobDone(job: PluginJob | null) {
    setRequest(null);
    setHighlight(job?.id ?? null);
    setReloadKey((k) => k + 1);
    void load(true);
    if (job) { chooseTab("jobs"); if (isLiveJob(job) || job.status === "paused") setWatching(job.id); }
  }

  const read = lastRead(plugins);

  if (leaving) return null;
  return (
    <div>
      <PageHeader
        title={t("plugins.title")}
        info={t("plugins.info")}
        actions={<>
          {read && <span className="text-xs text-slate-500" data-testid="plugins-last-read">{watching ? t("plugins.rereadAfterJob") : t("plugins.lastRead", { time: formatDateTime(read, locale) })}</span>}
          <Button variant="outline" loading={busy} onClick={() => void load(true)}><RefreshCw size={15} aria-hidden="true" />{t("plugins.refresh")}</Button>
        </>}
        tabs={<Tabs items={[{ key: "plugins", label: t("plugins.tab.plugins") }, { key: "jobs", label: t("plugins.tab.jobs") }]} active={tab} onChange={(k) => chooseTab(k as Tab)} />}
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
