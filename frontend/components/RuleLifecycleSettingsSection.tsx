"use client";

import { useCallback, useEffect, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { ConflictNotice } from "@/components/ui/ConflictNotice";
import { Input } from "@/components/ui/Field";
import { Loading } from "@/components/ui/Loading";
import { useToast } from "@/components/ui/Toast";
import { InfoTip } from "@/components/ui/Tooltip";
import { api, GovernanceSettings } from "@/lib/api";
import { useEditConflict } from "@/lib/editConflict";
import { announceRuleLifecycle, DEFAULT_CONFIG } from "@/lib/ruleLifecycle";
import { useCan } from "@/lib/usePermissions";
import { useDirty } from "@/lib/useDirty";
import { useUnsavedGuard } from "@/lib/unsavedGuard";
import { announceVersion, useVersionSync } from "@/lib/versionSync";

/** The allowed ranges (the server checks the same: routers/governance.py LIFECYCLE_RANGES). */
export const LIFECYCLE_RANGES = {
  interval: { min: 30, max: 1095 },
  reviewWarn: { min: 0, max: 90 },
  expiryWarn: { min: 0, max: 30 },
} as const;

const inRange = (text: string, range: { min: number; max: number }) => {
  const n = Number(text);
  return text.trim() !== "" && Number.isInteger(n) && n >= range.min && n <= range.max;
};

/**
 * Settings > Access > Rule lifecycle (R22, B9/B12): the switch (off by default) and, once on, the review interval and the two warning periods. Saving
 * sends the version the form was loaded with (R23), so a change made in the meantime is reported instead of overwritten. Only `settings.write` sees it;
 * the server decides again.
 */
export function RuleLifecycleSettingsSection() {
  const { t, errorMessage } = useLanguage();
  const toast = useToast();
  const writable = useCan("settings.write");
  const [cfg, setCfg] = useState<GovernanceSettings | null>(null);
  const [missing, setMissing] = useState(false);
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const { conflict, capture, clear } = useEditConflict();
  const [enabled, setEnabled] = useState(false);
  const [reviewInterval, setReviewInterval] = useState(String(DEFAULT_CONFIG.reviewIntervalDays));
  const [reviewWarn, setReviewWarn] = useState(String(DEFAULT_CONFIG.reviewWarnDays));
  const [expiryWarn, setExpiryWarn] = useState(String(DEFAULT_CONFIG.expiryWarnDays));
  // The duty switches and the cleanup lists write the same governance object: follow their version, or this save would be refused after theirs.
  // The version lives in a state of its own: replacing `cfg` would make the form take what is typed so far as the new "saved" state (Save would grey out).
  const [version, setVersion] = useState<string | undefined>(undefined);
  useVersionSync("governance", version, setVersion);

  const apply = useCallback((data: GovernanceSettings) => {
    clear();
    setCfg(data);
    setVersion(data.version);
    setEnabled(!!data.rule_lifecycle_enabled);
    setReviewInterval(String(data.rule_review_interval_days ?? DEFAULT_CONFIG.reviewIntervalDays));
    setReviewWarn(String(data.rule_review_warn_days ?? DEFAULT_CONFIG.reviewWarnDays));
    setExpiryWarn(String(data.rule_expiry_warn_days ?? DEFAULT_CONFIG.expiryWarnDays));
  }, [clear]);

  useEffect(() => {
    let active = true;
    Promise.resolve().then(() => api.getGovernance()).then((g) => { if (active) apply(g); }).catch((e) => {
      if (!active) return;
      // A server that does not know the lifecycle sends no switch: the section stays away rather than show an error box.
      if ((e as { status?: number } | null)?.status === 404) setMissing(true);
      else setError(errorMessage(e, "ruleLifecycle.settings.loadFailed"));
    });
    return () => { active = false; };
  }, [apply, errorMessage]);

  const valid = inRange(reviewInterval, LIFECYCLE_RANGES.interval) && inRange(reviewWarn, LIFECYCLE_RANGES.reviewWarn) && inRange(expiryWarn, LIFECYCLE_RANGES.expiryWarn);
  const payload = { enabled, reviewInterval, reviewWarn, expiryWarn };
  const dirty = useDirty(payload, cfg);
  useUnsavedGuard(dirty);

  async function save(e: React.FormEvent) {
    e.preventDefault();
    if (!cfg || !valid || saving) return;
    setError("");
    setSaving(true);
    try {
      const saved = await api.saveRuleLifecycleSettings({
        rule_lifecycle_enabled: enabled, rule_review_interval_days: Number(reviewInterval), rule_review_warn_days: Number(reviewWarn), rule_expiry_warn_days: Number(expiryWarn),
        ...(version ? { expected_version: version } : {}),
      });
      announceVersion("governance", version, saved.version);
      apply(saved);
      announceRuleLifecycle(saved);
      toast.show(t("ruleLifecycle.settings.saved"), "success");
    } catch (err) {
      if (!capture(err)) setError(errorMessage(err, "common.saveFailed"));
    } finally {
      setSaving(false);
    }
  }

  if (!writable || missing) return null;

  const number = (id: string, label: string, hint: string, value: string, set: (v: string) => void, range: { min: number; max: number }) => {
    const valid = inRange(value, range);
    return (
      <div className="max-w-xs text-sm">
        <span className="mb-1 flex items-center gap-1"><label htmlFor={`rule-lifecycle-${id}`} className="font-medium text-slate-700">{label}</label><InfoTip text={hint} size={13} /></span>
        <Input id={`rule-lifecycle-${id}`} type="number" inputMode="numeric" min={range.min} max={range.max} step={1} value={value} aria-invalid={!valid} onChange={(e) => set(e.target.value)} />
        <span className={`mt-1 block text-xs ${valid ? "text-slate-500" : "text-red-700"}`}>{t("ruleLifecycle.settings.range", range)}</span>
      </div>
    );
  };

  return (
    <section id="rule-lifecycle" className="scroll-mt-4 space-y-4 rounded-xl border border-slate-200 bg-white p-5">
      <h2 className="flex items-center gap-2 text-lg font-medium">{t("ruleLifecycle.settings.title")}<InfoTip text={t("ruleLifecycle.settings.intro")} /></h2>
      {!cfg && !error && <Loading>{t("common.loading")}</Loading>}
      {cfg && (
        <form onSubmit={save} className="space-y-4">
          <div className="flex items-center gap-2">
            <label className="flex items-center gap-2 text-sm font-medium">
              <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
              {t("ruleLifecycle.settings.enable")}
            </label>
            <InfoTip text={t("ruleLifecycle.settings.enableHint")} size={13} />
          </div>
          {enabled && (
            <div className="space-y-4">
              {number("interval", t("ruleLifecycle.settings.interval"), t("ruleLifecycle.settings.intervalHint"), reviewInterval, setReviewInterval, LIFECYCLE_RANGES.interval)}
              {number("review-warn", t("ruleLifecycle.settings.reviewWarn"), t("ruleLifecycle.settings.reviewWarnHint"), reviewWarn, setReviewWarn, LIFECYCLE_RANGES.reviewWarn)}
              {number("expiry-warn", t("ruleLifecycle.settings.expiryWarn"), t("ruleLifecycle.settings.expiryWarnHint"), expiryWarn, setExpiryWarn, LIFECYCLE_RANGES.expiryWarn)}
            </div>
          )}
          {conflict && <ConflictNotice conflict={conflict} onReload={async () => { setError(""); apply(await api.getGovernance()); }} />}
          {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
          <div className="flex justify-end border-t border-slate-100 pt-4">
            <Button type="submit" disabled={saving || !dirty || !valid} loading={saving}>{t("common.save")}</Button>
          </div>
        </form>
      )}
      {!cfg && error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
    </section>
  );
}
