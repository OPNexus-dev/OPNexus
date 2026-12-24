"use client";

import { useLanguage } from "@/components/LanguageProvider";
import type { Host } from "@/lib/api";
import Link from "next/link";

/** RV18b B4: the firewalls that are in no cluster in the live comparisons: a link per name, and the state of each (an unreachable or switched-off firewall is named, not just listed). */
export function SoloHosts({ hosts }: { hosts: Host[] }) {
  const { t } = useLanguage();
  const unreachable = hosts.filter((h) => h.enabled !== false && h.status === "offline");
  return (
    <>
      <div className="flex flex-wrap gap-2">
        {hosts.map((host) => {
          const tag = host.enabled === false || host.status === "disabled" ? t("drift.soloDisabled") : host.status === "offline" ? t("drift.soloOffline") : null;
          return (
            <Link key={host.id} href={`/hosts/${host.id}`} className="rounded-full bg-slate-100 px-3 py-1 text-sm text-sky-700 hover:bg-slate-200">
              {host.name}{tag && <span className="ml-1.5 text-red-600" data-testid="solo-host-tag">({tag})</span>}
            </Link>
          );
        })}
      </div>
      {unreachable.length > 0 && (
        <p role="alert" className="mt-2 text-sm text-red-600" data-testid="solo-unreachable">{t("drift.soloUnreachable", { hosts: unreachable.map((h) => h.name).join(", ") })}</p>
      )}
    </>
  );
}
