"use client";

import { Button } from "@/components/ui/Button";
import { ConflictNotice } from "@/components/ui/ConflictNotice";
import { Input } from "@/components/ui/Field";
import { InfoTip } from "@/components/ui/Tooltip";
import { useLanguage } from "@/components/LanguageProvider";
import { api, LogSettings } from "@/lib/api";
import { useEditConflict } from "@/lib/editConflict";
import { useDirty } from "@/lib/useDirty";
import { useCan } from "@/lib/usePermissions";
import { useUnsavedGuard } from "@/lib/unsavedGuard";
import { useEffect, useState } from "react";

function formatBytes(bytes: number, locale: string) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit += 1; }
  return `${value.toLocaleString(locale, { maximumFractionDigits: unit >= 3 ? 1 : 0 })} ${units[unit]}`;
}

function LogUsage({ used, entries, limitGb, retentionDays, perDay, oldest, diskFree, diskTotal, paused }: { used: number; entries: number; limitGb: number; retentionDays: number; perDay?: number | null; oldest: string | null; diskFree?: number | null; diskTotal?: number | null; paused?: boolean }) {
  const { t, locale } = useLanguage();
  const limit = limitGb * 1024 ** 3;
  const share = limit > 0 ? Math.min(1, used / limit) : 0;
  // What the retention would need at the current rate, against what the limit and the disk allow (5 % of the disk stay free: below that the import pauses).
  const need = perDay ? perDay * retentionDays : 0;
  const limitShort = limit > 0 && need > limit;
  const kept = limit > 0 ? Math.min(need, limit) : need;
  const diskShort = !!diskTotal && diskFree != null && kept - used > diskFree - diskTotal * 0.05;
  return (
    <div className="space-y-1.5">
      <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
        <span className="text-slate-700">
          {t("settings.logs.usage", { used: formatBytes(used, locale), limit: limitGb > 0 ? formatBytes(limit, locale) : t("settings.logs.unlimited") })}
        </span>
        <span className="text-xs text-slate-500">{oldest ? t("settings.logs.storedSince", { count: entries.toLocaleString(locale), date: new Date(oldest).toLocaleDateString(locale) }) : t("settings.logs.stored", { count: entries.toLocaleString(locale) })}</span>
      </div>
      {limitGb > 0 && (
        <div role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(share * 100)} aria-label={t("settings.logs.usageAria")} className="h-2 overflow-hidden rounded-full bg-slate-200">
          <div className={`h-full rounded-full ${share > 0.8 ? "bg-flame-500" : "bg-brand-500"}`} style={{ width: `${Math.max(2, share * 100)}%` }} />
        </div>
      )}
      {perDay ? <p className="text-xs text-slate-500">{t("settings.logs.rate", { perDay: formatBytes(perDay, locale) })}</p> : null}
      {limitShort && <p className="rounded-lg bg-amber-50 p-2.5 text-sm text-amber-800" data-testid="logs-limit-short">{t("settings.logs.limitShort", { days: (limit / perDay!).toLocaleString(locale, { maximumFractionDigits: 1 }), retention: retentionDays })}</p>}
      {diskShort && !paused && <p className="rounded-lg bg-amber-50 p-2.5 text-sm text-amber-800" data-testid="logs-disk-short">{t("settings.logs.diskShort", { need: formatBytes(kept, locale) })}</p>}
      {paused ? (
        <p role="alert" className="rounded-lg bg-red-50 p-2.5 text-sm text-red-700">{t("settings.logs.diskPaused", { free: formatBytes(diskFree ?? 0, locale) })}</p>
      ) : diskFree != null && diskTotal ? (
        <p className={`text-xs ${diskFree / diskTotal < 0.15 ? "font-medium text-flame-600" : "text-slate-500"}`}>
          {t("settings.logs.diskFree", { free: formatBytes(diskFree, locale), total: formatBytes(diskTotal, locale) })}{diskFree / diskTotal < 0.15 ? ` ${t("settings.logs.diskLow")}` : ""}
        </p>
      ) : null}
    </div>
  );
}

export function LogIngestSection() {
  const { t, errorMessage } = useLanguage();
  const readOnly = !useCan("logs.settings");
  const [ls, setLs] = useState<LogSettings | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [saving, setSaving] = useState(false);
  const { conflict, capture, clear } = useEditConflict();   // R23: somebody saved these settings first

  const [enabled, setEnabled] = useState(true);
  const [pollInterval, setPollInterval] = useState(30);
  const [retentionDays, setRetentionDays] = useState(7);
  const [maxSizeGb, setMaxSizeGb] = useState(10);

  function applyFromServer(data: LogSettings) {
    clear();
    setLs(data);
    setEnabled(data.enabled);
    setPollInterval(data.poll_interval_seconds);
    setRetentionDays(data.retention_days);
    setMaxSizeGb(data.max_size_gb);
  }

  useEffect(() => {
    api.logSettings().then(applyFromServer).catch((e) => setError(errorMessage(e)));
  }, [errorMessage]);

  const payload = { enabled, poll_interval_seconds: pollInterval, retention_days: retentionDays, max_size_gb: maxSizeGb };
  const dirty = useDirty(payload, ls);
  useUnsavedGuard(dirty);

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setNotice("");
    setSaving(true);
    try {
      const data = await api.saveLogSettings({ ...payload, ...(ls?.version ? { expected_version: ls.version } : {}) });
      applyFromServer(data);
      setNotice(t("settings.logs.saved"));
    } catch (e) {
      if (!capture(e)) setError(errorMessage(e, "common.saveFailed"));
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="space-y-4 rounded-xl border border-slate-200 bg-white p-5">
      <h2 className="flex items-center gap-2 text-lg font-medium">{t("settings.logs.title")}<InfoTip text={t("settings.logs.intro")} /></h2>
      <form onSubmit={save} className="space-y-4">
        <fieldset disabled={readOnly} className="min-w-0 space-y-4">
          <label className="flex items-center gap-2 text-sm font-medium">
            <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
            {t("settings.logs.enabled")}
          </label>
          <div className="grid gap-3 sm:grid-cols-3">
            <label className="block text-sm">
              <span className="mb-1 block font-medium text-slate-700">{t("settings.logs.pollInterval")}</span>
              <Input type="number" aria-label={t("settings.logs.pollInterval")} min={10} value={pollInterval} onChange={(e) => setPollInterval(Number(e.target.value))} />
            </label>
            <label className="block text-sm">
              <span className="mb-1 block font-medium text-slate-700">{t("settings.logs.retention")}</span>
              <Input type="number" aria-label={t("settings.logs.retention")} min={1} value={retentionDays} onChange={(e) => setRetentionDays(Number(e.target.value))} />
            </label>
            <label className="block text-sm">
              <span className="mb-1 flex items-center gap-1 font-medium text-slate-700">{t("settings.logs.maxSize")}<InfoTip text={t("settings.logs.maxSizeHint")} size={13} /></span>
              <Input type="number" aria-label={t("settings.logs.maxSize")} min={0} step={0.5} value={maxSizeGb} onChange={(e) => setMaxSizeGb(Number(e.target.value))} />
            </label>
          </div>
          {ls && <LogUsage used={ls.used_bytes} entries={ls.entries} limitGb={ls.max_size_gb} retentionDays={ls.retention_days} perDay={ls.bytes_per_day} oldest={ls.oldest_at} diskFree={ls.disk_free_bytes} diskTotal={ls.disk_total_bytes} paused={ls.ingest_paused} />}
          {conflict && <ConflictNotice conflict={conflict} onReload={async () => { setError(""); applyFromServer(await api.logSettings()); }} />}
          <div className="flex justify-end border-t border-slate-100 pt-4"><Button type="submit" disabled={saving || !ls || !dirty}>{t("common.save")}</Button></div>
        </fieldset>
      </form>
      {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
      {notice && <p role="status" className="text-sm text-emerald-700">{notice}</p>}
    </section>
  );
}
