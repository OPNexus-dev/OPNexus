"use client";

import { ShieldAlert } from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/Badge";
import { Skeleton } from "@/components/ui/Skeleton";
import { useLanguage } from "@/components/LanguageProvider";
import { api, ComplianceHost } from "@/lib/api";
import { usePermitted } from "@/lib/usePermissions";
import { SectionCard } from "./parts";

/** Security posture. Has its own data hook, so a card that is hidden or locked (not mounted) asks nothing; right: security.read. */
export function PostureCard() {
  const { t } = useLanguage();
  const mayCompliance = usePermitted("security.read");
  const [posture, setPosture] = useState<ComplianceHost[] | null>(null);

  useEffect(() => {
    if (mayCompliance === null) return;
    if (!mayCompliance) { setPosture([]); return; }
    let active = true;
    api.listCompliance().then((d) => active && setPosture(d)).catch(() => active && setPosture([]));
    return () => { active = false; };
  }, [mayCompliance]);

  return (
    <SectionCard title={t("dashboard.securityPosture")} icon={ShieldAlert}>
      {posture === null ? (
        <Skeleton className="h-10" />
      ) : posture.filter((h) => h.score !== null).length === 0 ? (
        <p className="text-sm text-slate-500">{t("dashboard.postureNone")} <Link href="/security" className="text-sky-700 underline hover:no-underline">{t("dashboard.postureOpen")}</Link></p>
      ) : (
        <ul className="divide-y divide-slate-100">
          {[...posture].filter((h) => h.score !== null).sort((a, b) => (a.score ?? 0) - (b.score ?? 0)).slice(0, 6).map((h) => (
            <li key={h.host_id} className="flex items-center justify-between gap-3 py-2 text-sm">
              <Link href="/security" className="touch-pad min-w-0 truncate font-medium text-sky-700 hover:underline">{h.host_name}</Link>
              <div className="flex items-center gap-2">
                {h.counts && h.counts.critical > 0 && <Badge tone="danger">{h.counts.critical} {t("security.severity.critical")}</Badge>}
                <Badge tone={h.grade === "good" ? "success" : h.grade === "fair" ? "warning" : "danger"}>{h.score} / 100</Badge>
              </div>
            </li>
          ))}
        </ul>
      )}
    </SectionCard>
  );
}
