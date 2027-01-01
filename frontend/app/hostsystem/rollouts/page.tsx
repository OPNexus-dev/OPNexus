"use client";

import { useEffect, useState } from "react";
import { AreaNav } from "@/components/AreaNav";
import { useLanguage } from "@/components/LanguageProvider";
import { SettingRolloutsPanel } from "@/components/settings/SettingRolloutsPanel";
import { PageHeader } from "@/components/ui/PageHeader";

/** The roll-outs of a setting from the comparison (/hostsystem/fleet) to other firewalls; `?job=` marks the one that was just started. */
export default function SettingRolloutsPage() {
  const { t } = useLanguage();
  const [highlight, setHighlight] = useState<string | null>(null);
  useEffect(() => { setHighlight(new URLSearchParams(window.location.search).get("job")); }, []);
  return (
    <div className="space-y-3">
      <PageHeader title={t("fleetSettings.tabs.rollouts")} info={t("fleetSettings.info")} tabs={<AreaNav area="base" active="rollouts" />} />
      <SettingRolloutsPanel highlightJobId={highlight} />
    </div>
  );
}
