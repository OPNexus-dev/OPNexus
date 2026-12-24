"use client";

import { useLanguage } from "@/components/LanguageProvider";
import { findingKey, findingParams, FwFinding } from "@/lib/fwAccounts";

/** The text of one finding of the target check (a block, a risk or a warning): `network.<kind>.<code>` with its parameters. */
export function useFindingText() {
  const { t } = useLanguage();
  return (kind: "blocks" | "risks" | "warnings", finding: FwFinding) => {
    const key = findingKey(kind, finding.code);
    const text = t(key, findingParams(finding));
    return text === key ? finding.code : text;
  };
}
