"use client";

// One firewall: can Guarded Change protect it right now, with which protection, and what is open on it.
import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Loading } from "@/components/ui/Loading";
import { useLanguage } from "@/components/LanguageProvider";
import { useReadOnlyFor } from "@/lib/useReadOnly";
import { api, GuardedChangeCapability, GuardedChangeProfile, GuardedChangeProtection, Host } from "@/lib/api";
import { PLUGIN_INSTALL_COMMAND } from "@/lib/guardedChangePackage";
import { historyHref, newChangeHref, newTestHref, setupHref } from "@/lib/guardedChangeSubpages";
import { CapabilityView, FirewallAlerts } from "@/components/guarded-change/HostStatus";
import { tOr } from "@/components/guarded-change/common";
import { ActiveOperations, useOperations } from "@/components/guarded-change/pages";

export default function SetupCheckPage() {
  const { t, ts } = useLanguage();
  const hostId = String(useParams()?.host ?? "");
  const readOnly = useReadOnlyFor("guarded_change.operate");
  const [host, setHost] = useState<Host | null>(null);
  const [p, setP] = useState<GuardedChangeProtection | null | undefined>(undefined);
  const [cap, setCap] = useState<GuardedChangeCapability | null>(null);
  const [profiles, setProfiles] = useState<GuardedChangeProfile[]>([]);
  const ops = (useOperations() ?? []).filter(o => o.host_id === hostId);
  const check = () => {
    setCap(null); setP(undefined);
    api.guardedChangeCapability(hostId).then(setCap).catch(() => setCap({ reachable: false, supported: false, problems: [t("guarded_change.capUnreachable")] }));
    api.guardedChangeProtection(hostId).then(setP).catch(() => setP(null));
  };
  useEffect(() => {
    api.listHosts().then(h => setHost(h.find(x => x.id === hostId) ?? null)).catch(() => setHost(null));
    api.guardedChangeProfiles().then(all => setProfiles(all.filter(x => x.host_id === hostId))).catch(() => setProfiles([]));
    check();
  }, [hostId]);
  // while something is open: ask again for what the firewall can only say when asked (live alarms, e.g. disk full)
  const unresolved = ops.some(o => o.state !== "done" || o.holds_lock);
  useEffect(() => {
    if (!unresolved) return;
    const id = setInterval(() => { api.guardedChangeCapability(hostId).then(setCap).catch(() => { /* the next round */ }); }, 30000);
    return () => clearInterval(id);
  }, [hostId, unresolved]);
  const line = (label: string, ok: boolean, text: string, extra?: React.ReactNode) =>
    <div className="flex flex-wrap items-center gap-2 py-2 text-sm">
      <span className="w-32 font-medium text-slate-700">{label}</span>
      <Badge tone={ok ? "success" : "warning"}>{text}</Badge>{extra}
    </div>;
  const why = (codes: string[]) => codes.map(c => tOr(t, `guarded_change.blocker.${c}`, c)).join(" ");
  return <div className="space-y-4">
    <h2 className="text-lg font-semibold text-slate-800">{host?.name ?? ""}</h2>
    <ActiveOperations ops={ops} />
    <Card className="space-y-3 p-4" data-testid="gc-check">
      {/* missing plugin, missing privilege, not reachable: one clear sentence below, not the firewall's raw answer */}
      {(p === null || (p && ["ready", "too_old", "unsupported"].includes(p.plugin))) &&
        <CapabilityView cap={cap} hostId={hostId} ifaces={Array.from(new Set(profiles.map(x => x.source_iface)))} readOnly={readOnly} onRetest={check} />}
      {p === undefined ? <Loading className="py-1">{t("guarded_change.capChecking")}</Loading> : p === null ? null : p.plugin !== "ready"
        ? <div className="space-y-2 text-sm">
            <p className="font-medium text-amber-800">{t(`guarded_change.pluginState.${p.plugin}`)}</p>
            {p.plugin === "too_old" && <p>{t("guarded_change.ui.tooOldHow")} <code className="break-all rounded bg-slate-100 px-2 py-1">{PLUGIN_INSTALL_COMMAND}</code></p>}
            {p.detail && <details className="text-slate-500"><summary className="cursor-pointer">{t("guarded_change.ui.details")}</summary><p className="mt-1 break-all font-mono text-xs">{ts(p.detail)}</p></details>}
            {p.plugin !== "not_installed" && <Button variant="outline" onClick={check}>{t("guarded_change.hostAction.check")}</Button>}
            {p.plugin === "not_installed" && <Link href={setupHref(hostId, "install")} className="inline-flex items-center rounded-lg bg-brand-500 px-3 py-2 font-medium text-white hover:bg-brand-600">{t("guarded_change.hostAction.install")}</Link>}
          </div>
        : <div className="divide-y divide-slate-100">
            {line(t("guarded_change.basic.level"), p.basic.possible, t(p.basic.possible ? "guarded_change.basic.possible" : "guarded_change.basic.notPossible"),
              !p.basic.possible && <span className="text-slate-600">{why(p.basic.blockers)}</span>)}
            {line(t("guarded_change.basic.levelFull"), p.full.possible, t(p.full.possible ? "guarded_change.basic.possible" : "guarded_change.basic.notPossible"),
              p.default_profile_id === null
                ? <Link className="text-sky-700 underline" href={newTestHref(hostId)}>{t("guarded_change.basic.createTest")}</Link>
                : !p.full.possible && <span className="text-slate-600">{why(p.full.blockers)}</span>)}
          </div>}
      <FirewallAlerts hostId={hostId} readOnly={readOnly} refreshKey={ops.map(o => o.state).join()} />
    </Card>
    <div className="flex flex-wrap gap-3 text-sm">
      {p && p.plugin === "ready" && !p.locked && (p.basic.possible || p.full.possible) &&
        <Link href={newChangeHref(hostId)} className="inline-flex items-center rounded-lg bg-brand-500 px-4 py-2 font-medium text-white hover:bg-brand-600">{t("guarded_change.basic.newChange")}</Link>}
      <Link href={historyHref(hostId)} className="inline-flex items-center rounded-lg border border-slate-300 px-4 py-2 font-medium text-slate-700 hover:bg-slate-100">{t("guarded_change.sub.history")}</Link>
    </div>
  </div>;
}
