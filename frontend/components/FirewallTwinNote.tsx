"use client";

import { useLanguage } from "@/components/LanguageProvider";
import { FirewallTwin } from "@/lib/firewallTwins";

/** The line under a firewall of a preview: "exists on the firewall, will be linked" or the named conflict (RV30, audit 5). */
export function FirewallTwinNote({ twin }: { twin: FirewallTwin | undefined }) {
  const { t } = useLanguage();
  if (!twin) return null;
  if (twin.state === "link") return <p data-testid="firewall-twin-link" className="mt-2 rounded-lg bg-emerald-50 p-2 text-sm text-emerald-800">{t("review.twin.link")}</p>;
  const params = { name: String(twin.params?.name ?? ""), count: Number(twin.params?.count ?? 0), host: twin.host_name };
  return <p role="alert" data-testid="firewall-twin-conflict" className="mt-2 rounded-lg bg-red-50 p-2 text-sm text-red-700">{t(`review.twin.${twin.code ?? "exists_live"}`, params)}</p>;
}
