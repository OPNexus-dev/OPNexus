"use client";

import { Lock } from "lucide-react";
import { useLanguage } from "@/components/LanguageProvider";
import type { MissingKey } from "@/lib/vpnForm";

/** A roll-out that cannot start because a required key is not stored (RV7 B2): says that it is blocked, which key, and how to fix it. */
export function KeyBlockedNotice({ missing }: { missing: MissingKey[] }) {
  const { t } = useLanguage();
  if (missing.length === 0) return null;
  const keys = missing.map((key) => t(`validation.fields.${key}`)).join(", ");
  return (
    <p role="alert" data-testid="key-blocked" className="flex items-start gap-2 rounded-lg border border-flame-300 bg-flame-50 p-3 text-sm font-medium text-flame-800">
      <Lock size={16} className="mt-0.5 shrink-0" />
      <span>{t("review.keyBlocked", { count: missing.length, keys })}</span>
    </p>
  );
}
