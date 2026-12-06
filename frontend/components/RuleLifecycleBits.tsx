"use client";

import { useCallback } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Tooltip } from "@/components/ui/Tooltip";
import { ExpiryState, RuleLifecycle } from "@/lib/api";
import { expiryTone, KNOWN_REASONS, LifecycleConfig, lifecycleBadges } from "@/lib/ruleLifecycle";

/** Dates the way the page shows them: an instant in the browser's time zone, a plain review date as a date. */
export function useLifecycleFormat() {
  const { locale } = useLanguage();
  const instant = useCallback((iso: string) => new Date(iso).toLocaleString(locale, { dateStyle: "medium", timeStyle: "short" }), [locale]);
  const day = useCallback((ymd: string) => (ymd ? new Date(`${ymd}T12:00:00`).toLocaleDateString(locale) : ""), [locale]);
  return { instant, day };
}

/**
 * The lifecycle of a rule in the list (R22): review overdue / due, "switches off on ...", an expiry that did not happen. Renders NOTHING for a rule
 * without lifecycle data and while the feature is off (`config` is null then, and the server sends `lifecycle: null`).
 */
export function LifecycleBadges({ lifecycle, config }: { lifecycle: RuleLifecycle | null | undefined; config: LifecycleConfig | null }) {
  const { t } = useLanguage();
  const fmt = useLifecycleFormat();
  const badges = lifecycleBadges(lifecycle, config, fmt);
  if (badges.length === 0) return null;
  return (
    <span className="mt-1 flex flex-wrap items-center gap-1" data-testid="lifecycle-badges">
      {badges.map((b) => {
        const badge = <Badge tone={b.tone}>{t(`ruleLifecycle.badge.${b.text}`, b.params)}</Badge>;
        return b.tip ? <Tooltip key={b.key} content={t(`ruleLifecycle.badge.${b.tip}`)}><span>{badge}</span></Tooltip> : <span key={b.key}>{badge}</span>;
      })}
    </span>
  );
}

/** State of the automatic expiry as a badge (nothing for "none": no automatic expiry is set). */
export function ExpiryStateBadge({ state }: { state: ExpiryState }) {
  const { t } = useLanguage();
  if (state === "none") return null;
  return <Badge tone={expiryTone(state)}>{t(`ruleLifecycle.state.${state}`)}</Badge>;
}

/**
 * Why the last automatic expiry did not happen, as a sentence. The server sends a code, never prose (B4.3); a code this version does not know
 * is shown as it is. Findings of the management check come without addresses, only the firewalls are named.
 */
export function reasonText(t: (key: string, params?: Record<string, string | number>) => string, detail: RuleLifecycle["expiry_detail"] | null | undefined, code?: string | null): string {
  const reason = code ?? (typeof detail?.code === "string" ? detail.code : null);
  if (!reason) return "";
  const known = (KNOWN_REASONS as readonly string[]).includes(reason);
  const base = known ? t(`ruleLifecycle.reason.${reason}`) : t("ruleLifecycle.reason.other", { code: reason });
  const hosts = Array.isArray(detail?.hosts) ? (detail!.hosts as unknown[]).filter((h): h is string => typeof h === "string") : [];
  return hosts.length > 0 ? `${base} ${t("ruleLifecycle.reason.hosts", { hosts: hosts.join(", ") })}` : base;
}

export function ExpiryReason({ lifecycle }: { lifecycle: Pick<RuleLifecycle, "expiry_detail" | "expiry_state"> }) {
  const { t } = useLanguage();
  if (lifecycle.expiry_state === "none" || lifecycle.expiry_state === "scheduled") return null;
  const text = reasonText(t, lifecycle.expiry_detail);
  return text ? <span className="text-xs text-slate-600">{text}</span> : null;
}
