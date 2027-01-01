"use client";

import { useLanguage } from "@/components/LanguageProvider";

/** A new rule starts without source and destination (1.48 S3); whoever then chooses "any" for both in a pass rule is told so. */
export function AllowAllWarning({ rule }: { rule: { action: string; source_net: string; destination_net: string; destination_port?: string | null } }) {
  const { t } = useLanguage();
  const any = (value: string) => value.trim().toLowerCase() === "any";
  if (rule.action !== "pass" || !any(rule.source_net) || !any(rule.destination_net) || rule.destination_port) return null;
  return <p className="rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-sm text-amber-800" role="alert">{t("rules.allowAll")}</p>;
}
