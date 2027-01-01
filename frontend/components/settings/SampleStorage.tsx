"use client";

import { InfoTip } from "@/components/ui/Tooltip";
import { useLanguage } from "@/components/LanguageProvider";
import { api, SampleStorage as Report } from "@/lib/api";
import { formatBytes } from "@/lib/ids";
import { useEffect, useState } from "react";

/** One line under "Sampling and retention": what the measurements take on disk now and about how much they will take with the saved settings. */
export function SampleStorage({ reload }: { reload?: string }) {
  const { t, locale } = useLanguage();
  const [report, setReport] = useState<Report | null>(null);
  useEffect(() => {
    // Extra information only: when it cannot be read the settings stay as they are.
    api.sampleStorage().then(setReport).catch(() => setReport(null));
  }, [reload]);
  if (!report || typeof report.used_bytes !== "number") return null;
  const { used_bytes: used, expected_bytes: expected, disk_free_bytes: free } = report;
  const tight = expected != null && free != null && expected - used > free;
  return (
    <div className="border-t border-slate-100 pt-3 text-sm text-slate-600" data-testid="sample-storage">
      <p className="flex flex-wrap items-center gap-1.5">
        {t("settings.storage.samples", { used: formatBytes(used, locale), count: report.samples.toLocaleString(locale) })}
        {expected != null && <> {t("settings.storage.expected", { expected: formatBytes(expected, locale) })}</>}
        <InfoTip text={t("settings.storage.hint")} size={13} />
      </p>
      {free != null && (
        <p className={tight ? "mt-1 font-medium text-flame-600" : "mt-1 text-xs text-slate-500"}>
          {t("settings.storage.free", { free: formatBytes(free, locale) })}{tight ? ` ${t("settings.storage.tight")}` : ""}
        </p>
      )}
    </div>
  );
}
