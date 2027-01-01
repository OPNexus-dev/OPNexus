"use client";

// Guarded Change, start page: what is running or needs somebody, then every firewall with its state and the one thing to do.
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/Badge";
import { Card } from "@/components/ui/Card";
import { Loading } from "@/components/ui/Loading";
import { useLanguage } from "@/components/LanguageProvider";
import { api, Host } from "@/lib/api";
import { legacyGuardedChangeTarget, newChangeHref, setupHref } from "@/lib/guardedChangeSubpages";
import { ActiveOperations, hostState, queryParam, useOperations, useProtections } from "@/components/guarded-change/pages";

export default function GuardedChangePage() {
  const { t, errorMessage } = useLanguage();
  const router = useRouter();
  const [hosts, setHosts] = useState<Host[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [first, setFirst] = useState("");
  const ops = useOperations(e => setError(errorMessage(e, "guarded_change.loadFailed")));
  useEffect(() => {
    // old address of an operation: /guarded-change?host=<id>&op=<id>
    const target = legacyGuardedChangeTarget(window.location.search);
    if (target) { router.replace(target); return; }
    setFirst(queryParam("host") ?? "");
    api.listHosts().then(setHosts).catch(e => { setHosts([]); setError(errorMessage(e, "guarded_change.loadFailed")); });
  }, []);
  const protections = useProtections((hosts ?? []).map(h => h.id));
  const rows = [...(hosts ?? [])].sort((a, b) => Number(b.id === first) - Number(a.id === first))
    .map(h => ({ host: h, state: hostState(h.id, protections[h.id], ops ?? []) }));
  const ready = rows.find(r => r.state.action === "change");
  const missing = rows.find(r => r.state.action === "install" || r.state.action === "check");
  const primary = ready ? { href: newChangeHref(rows[0]?.state.action === "change" ? rows[0].host.id : ready.host.id), label: t("guarded_change.basic.newChange") }
    : missing ? { href: missing.state.href, label: t("guarded_change.basic.protect") } : null;
  return <div className="space-y-4">
    {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
    <ActiveOperations ops={ops ?? []} />
    {!hosts || !ops ? <Loading className="py-8">{t("guarded_change.loading")}</Loading> : <>
      {primary && <div className="flex justify-end"><Link href={primary.href} className="inline-flex items-center rounded-lg bg-brand-500 px-4 py-2 text-sm font-medium text-white hover:bg-brand-600" data-testid="gc-primary">{primary.label}</Link></div>}
      <Card className="divide-y divide-slate-100" data-testid="gc-firewalls">
        {rows.length === 0 && <p className="p-4 text-sm text-slate-500">{t("guarded_change.basic.noFirewalls")}</p>}
        {rows.map(({ host, state }) => <div key={host.id} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3" data-state={state.key}>
          <Link href={setupHref(host.id)} className="min-w-0 flex-1 basis-40 break-words font-medium text-slate-800 hover:underline">{host.name}</Link>
          <Badge tone={state.tone}>{t(`guarded_change.hostState.${state.key}`)}</Badge>
          <span className="ml-auto flex justify-end sm:ml-0 sm:w-28">{state.action && <Link href={state.href} aria-label={`${t(`guarded_change.hostAction.${state.action}`)}: ${host.name}`}
            className="inline-flex items-center rounded-lg border border-slate-300 px-3 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-100">{t(`guarded_change.hostAction.${state.action}`)}</Link>}</span>
        </div>)}
      </Card>
    </>}
  </div>;
}
