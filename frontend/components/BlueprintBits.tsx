"use client";

import { useCallback } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge, BadgeTone } from "@/components/ui/Badge";
import { ItemStatus, Reason, reasonKnown, reasonParams, Verdict } from "@/lib/blueprints";

/** The sentence for a reason ``{code, params}`` of an object (preview verdict or run item); a code this page has no text for gets a generic one. */
export function useReasonText(): (reason: Reason | null | undefined) => string {
  const { t } = useLanguage();
  return useCallback((reason) => {
    if (!reason) return "";
    return reasonKnown(reason.code) ? t(`blueprints.item.${reason.code}`, reasonParams(reason.params)) : t("blueprints.item.unknown", { code: reason.code });
  }, [t]);
}

const VERDICT_TONE: Record<Verdict, BadgeTone> = {
  create: "success", link: "info", conflict: "danger", not_applicable: "neutral", missing_variable: "danger", draft_not_deployed: "warning",
  busy: "danger", alias_missing: "danger", outbound_mode: "danger", interface_differs: "danger", manual: "neutral",
};

/** The verdict of one object in the preview, always with its word (never colour alone). */
export function VerdictBadge({ verdict }: { verdict: Verdict }) {
  const { t } = useLanguage();
  return <Badge tone={VERDICT_TONE[verdict] ?? "neutral"}>{t(`blueprints.verdict.${verdict}`)}</Badge>;
}

const ITEM_TONE: Record<ItemStatus, BadgeTone> = {
  queued: "neutral", pushed: "warning", confirmed: "success", linked: "info", skipped: "neutral", failed: "danger", reverted: "warning",
};

export function ItemStatusBadge({ status }: { status: ItemStatus }) {
  const { t } = useLanguage();
  return <Badge tone={ITEM_TONE[status] ?? "neutral"}>{t(`blueprints.itemStatus.${status}`)}</Badge>;
}
