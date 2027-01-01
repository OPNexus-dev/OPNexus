"use client";

// Guarded Change on the host page: plugin and readiness in one line, and - what matters most - a lock held by Guarded Change
// (a running operation or a blocking alarm), with the way to it. Nothing at all for a firewall without the plugin.
import Link from "next/link";
import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/Badge";
import { useLanguage } from "@/components/LanguageProvider";
import { mayRead } from "@/lib/mayRead";
import { useGuardedChangeNav } from "@/lib/guardedChangeNav";
import { api, GuardedChangeCapability, GuardedChangeLock } from "@/lib/api";
import { operationHref, setupHref } from "@/lib/guardedChangeSubpages";

export function HostGuardedChange({ hostId }: { hostId: string }) {
  const { t } = useLanguage();
  const [cap, setCap] = useState<GuardedChangeCapability | null>(null);
  const [locks, setLocks] = useState<GuardedChangeLock[]>([]);
  useEffect(() => {
    let live = true;
    mayRead("guarded_change.read").then(async may => {
      if (!may) return;
      const [c, l] = await Promise.all([api.guardedChangeCapability(hostId).catch(() => null), api.guardedChangeLocks().catch(() => [])]);
      if (live) { setCap(c); setLocks(l.filter(x => x.host_id === hostId)); }
    }).catch(() => undefined);
    return () => { live = false; };
  }, [hostId]);
  const { visible } = useGuardedChangeNav();
  // switched off: only a LOCK is shown (a locked firewall must never be left unexplained); the readiness line is not
  const plugin = visible ? cap?.info?.plugin_version as string | undefined : undefined;
  if (!plugin && locks.length === 0) return null;
  const link = locks[0]?.op_id ? operationHref(locks[0].op_id) : setupHref(hostId);
  return <div className={`mb-6 flex flex-wrap items-center gap-2 rounded-lg border p-3 text-sm ${locks.length ? "border-red-300 bg-red-50" : "border-slate-200"}`} data-testid="host-guarded-change">
    <span className="font-medium text-slate-700">Guarded Change</span>
    {plugin && (cap?.supported ? <Badge tone="success">{t("guarded_change.capSupported")}</Badge> : <Badge tone="warning">{t("guarded_change.capUnsupported")}</Badge>)}
    {plugin && <span className="text-slate-500">{t("guarded_change.host.plugin", { v: plugin })}</span>}
    {locks.length > 0 && <span className="text-red-800">{locks.some(l => l.kind === "operation") ? t("guarded_change.host.lockedOp") : t("guarded_change.host.lockedAlarm")}</span>}
    <Link className="ml-auto text-sky-700 underline" href={link}>{t("guarded_change.host.open")}</Link>
  </div>;
}
