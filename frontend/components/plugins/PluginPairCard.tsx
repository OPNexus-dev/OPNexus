"use client";

// Plugins and IDS/IPS of the nodes of one HA pair, on the cluster view (1.46, P2): collapsed, with the number of differences in the summary. Read only.
import { useLanguage } from "@/components/LanguageProvider";
import { api } from "@/lib/api";
import { IdsFleet, PluginFleet, pairDifferenceCount } from "@/lib/plugins";
import { ShieldAlert } from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";
import { FindingList, idsFindingText, pairFindingText } from "./Findings";

export function PluginPairCard({ clusterName }: { clusterName: string }) {
  const { t } = useLanguage();
  const [plugins, setPlugins] = useState<PluginFleet | null>(null);
  const [ids, setIds] = useState<IdsFleet | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let active = true;
    Promise.all([api.getPluginFleet(clusterName), api.getIdsFleet(clusterName)])
      .then(([p, i]) => { if (active) { setPlugins(p); setIds(i); } })
      .catch(() => { if (active) setFailed(true); });
    return () => { active = false; };
  }, [clusterName]);

  if (failed) return <p className="mt-3 text-sm text-slate-500" data-testid="plugin-pair-failed">{t("plugins.pair.cardFailed")}</p>;
  if (!plugins || !ids) return null;

  const items = [
    ...plugins.findings.map((f, i) => ({ key: `p:${f.kind}:${f.plugin}:${i}`, text: pairFindingText(t, f) })),
    ...ids.findings.map((f, i) => ({ key: `i:${f.kind}:${f.host_ids.join(",")}:${i}`, text: idsFindingText(t, f, ids.stale_days) })),
  ];
  const differences = pairDifferenceCount(plugins, ids);

  return (
    <details className="mt-3 rounded-xl border border-slate-200 bg-white text-sm" data-testid="plugin-pair-card">
      <summary className="flex cursor-pointer flex-wrap items-center gap-1.5 p-3 font-medium text-slate-700">
        <ShieldAlert size={14} aria-hidden="true" /> {t("plugins.pair.cardTitle")}
        <span className="font-normal text-slate-500">· {differences > 0 ? t("plugins.pair.cardDifferences", { n: differences }) : t("plugins.pair.cardSame")}</span>
      </summary>
      {items.length > 0 ? <FindingList items={items} /> : <p className="px-5 py-3 text-slate-500">{t("plugins.pair.none")}</p>}
      <p className="flex flex-wrap gap-x-4 gap-y-1 border-t border-slate-100 px-5 py-2.5">
        <Link href="/plugins" className="text-sky-700 hover:underline">{t("plugins.pair.openPage")}</Link>
        <Link href="/ids" className="text-sky-700 hover:underline" data-testid="plugin-pair-open-ids">{t("plugins.pair.openIds")}</Link>
      </p>
    </details>
  );
}
