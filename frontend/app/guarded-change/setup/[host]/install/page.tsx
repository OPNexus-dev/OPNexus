"use client";

// The plugin is missing on this firewall: what to do, and the page notices by itself when it is there.
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { useLanguage } from "@/components/LanguageProvider";
import { api, Host } from "@/lib/api";
import { GC_ROOT, setupHref } from "@/lib/guardedChangeSubpages";
import { PLUGIN_INSTALL_COMMAND as COMMAND } from "@/lib/guardedChangePackage";

export default function SetupInstallPage() {
  const { t } = useLanguage();
  const router = useRouter();
  const hostId = String(useParams()?.host ?? "");
  const [host, setHost] = useState<Host | null>(null);
  const [copied, setCopied] = useState(false);
  useEffect(() => { api.listHosts().then(h => setHost(h.find(x => x.id === hostId) ?? null)).catch(() => setHost(null)); }, [hostId]);
  useEffect(() => {
    let live = true;
    const ask = () => api.guardedChangeProtection(hostId)
      .then(p => { if (live && p.plugin !== "not_installed" && p.plugin !== "unreachable") router.replace(setupHref(hostId, "check")); })
      .catch(() => { /* the next round */ });
    ask();
    const id = setInterval(ask, 5000);
    return () => { live = false; clearInterval(id); };
  }, [hostId]);
  return <div className="space-y-4">
    <h2 className="text-lg font-semibold text-slate-800">{host?.name ?? ""}</h2>
    <Card className="space-y-3 p-4 text-sm" data-testid="gc-install">
      <p className="text-base font-medium text-slate-800">{t("guarded_change.basic.installTitle")}</p>
      <ol className="list-decimal space-y-2 pl-5 text-slate-700">
        <li>{t("guarded_change.basic.installRun")}
          <span className="mt-1 flex flex-wrap items-center gap-2"><code className="min-w-0 break-all rounded bg-slate-100 px-2 py-1">{COMMAND}</code>
            <Button variant="outline" onClick={() => { navigator.clipboard?.writeText(COMMAND).then(() => setCopied(true)).catch(() => setCopied(false)); }}>
              {t(copied ? "guarded_change.basic.copied" : "guarded_change.basic.copy")}</Button></span></li>
        <li>{t("guarded_change.basic.installRight")}</li>
      </ol>
      <p className="text-slate-500" role="status">{t("guarded_change.basic.installWaiting")}</p>
    </Card>
    <p><Link className="text-sm font-medium text-sky-700 underline" href={GC_ROOT}>{t("guarded_change.basic.backToList")}</Link></p>
  </div>;
}
