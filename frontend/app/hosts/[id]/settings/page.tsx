"use client";

import { useHost } from "@/components/host/HostShell";
import { HostVariables } from "@/components/HostVariables";
import { useLanguage } from "@/components/LanguageProvider";
import { ReplaceApiKey } from "@/components/ReplaceApiKey";
import { Card } from "@/components/ui/Card";
import { useCan } from "@/lib/usePermissions";

/** Firewall › Settings: the connection (API key) and the variables and interface roles of this firewall. */
export default function HostSettingsPage() {
  const { t } = useLanguage();
  const { host, setHost } = useHost();
  const mayManage = useCan("hosts.manage");
  return (
    <div>
      <Card className="flex flex-wrap items-center justify-between gap-3 p-5">
        <div className="min-w-0">
          <h2 className="text-lg font-semibold text-slate-900">{t("hostPages.connection")}</h2>
          <p className="break-all text-sm text-slate-500">{host.base_url}</p>
        </div>
        {mayManage && <ReplaceApiKey host={host} onReplaced={setHost} />}
      </Card>
      <HostVariables host={host} />
    </div>
  );
}
