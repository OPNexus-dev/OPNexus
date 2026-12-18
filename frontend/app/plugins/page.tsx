"use client";

// Plugins and IDS (1.46, package P2): which plugins are installed on which firewall, how the nodes of an HA pair differ, and the state of the intrusion
// detection (Suricata) of every firewall. Read only: nothing on this page changes a firewall.
import { useLanguage } from "@/components/LanguageProvider";
import { IdsPanel } from "@/components/plugins/IdsPanel";
import { PluginsPanel } from "@/components/plugins/PluginsPanel";
import { Button } from "@/components/ui/Button";
import { PageHeader } from "@/components/ui/PageHeader";
import { Tabs } from "@/components/ui/Tabs";
import { api } from "@/lib/api";
import { IdsFleet, PluginFleet } from "@/lib/plugins";
import { RefreshCw } from "lucide-react";
import { useCallback, useEffect, useState } from "react";

type Tab = "plugins" | "ids";

export default function PluginsPage() {
  const { t } = useLanguage();
  const [tab, setTab] = useState<Tab>("plugins");
  const [plugins, setPlugins] = useState<PluginFleet | null>(null);
  const [ids, setIds] = useState<IdsFleet | null>(null);
  const [pluginsError, setPluginsError] = useState(false);
  const [idsError, setIdsError] = useState(false);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async (fresh: boolean) => {
    setBusy(true);
    await Promise.all([
      api.getPluginFleet(undefined, fresh).then((r) => { setPlugins(r); setPluginsError(false); }).catch(() => setPluginsError(true)),
      api.getIdsFleet(undefined, fresh).then((r) => { setIds(r); setIdsError(false); }).catch(() => setIdsError(true)),
    ]);
    setBusy(false);
  }, []);

  useEffect(() => { void load(false); }, [load]);

  return (
    <div>
      <PageHeader
        title={t("plugins.title")}
        info={t("plugins.info")}
        actions={<Button variant="outline" loading={busy} onClick={() => void load(true)}><RefreshCw size={15} aria-hidden="true" />{t("plugins.refresh")}</Button>}
        tabs={<Tabs items={[{ key: "plugins", label: t("plugins.tab.plugins") }, { key: "ids", label: t("plugins.tab.ids") }]} active={tab} onChange={(k) => setTab(k as Tab)} />}
      />
      {tab === "plugins" ? <PluginsPanel fleet={plugins} error={pluginsError} /> : <IdsPanel fleet={ids} error={idsError} />}
    </div>
  );
}
