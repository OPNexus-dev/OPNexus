"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { api } from "@/lib/api";
import { BaselineDetail, deviatingSections } from "@/lib/baselines";
import { usePermitted } from "@/lib/usePermissions";

/**
 * One line on the backup block of the firewall page (1.47, A-5): "Baseline: 2 deviations" with a link to the baseline page. No card of its own. For an account
 * without `backups.read` nothing is asked and nothing is shown (the menu hides the page for it as well).
 */
export function HostBaselineLink({ hostId }: { hostId: string }) {
  const { t } = useLanguage();
  const may = usePermitted("backups.read");
  const [detail, setDetail] = useState<BaselineDetail | null>(null);
  useEffect(() => {
    if (may !== true) return;
    let active = true;
    api.getHostBaseline(hostId).then((d) => { if (active) setDetail(d); }).catch(() => {});
    return () => { active = false; };
  }, [may, hostId]);
  if (may !== true || !detail) return null;
  const areas = deviatingSections(detail.state.sections).filter((s) => !s.via_sync).length;
  const text = !detail.baseline ? t("hostDetail.baselineLink.none")
    : detail.state.state === "drift" && areas > 0 ? t("hostDetail.baselineLink.deviating", { count: areas })
    : detail.state.state === "clean" ? t("hostDetail.baselineLink.clean")
    : t("hostDetail.baselineLink.state", { state: t(`baselines.state.${detail.state.state}`) });
  return <Link href={`/baselines/${hostId}`} className="text-sm text-brand-600 hover:underline">{text}</Link>;
}
