"use client";

import { Badge } from "@/components/ui/Badge";
import { useLanguage } from "@/components/LanguageProvider";
import { Level, LEVEL_SYMBOL, levelTone, stateTone } from "@/lib/baselines";

/** The level of a deviation: word and symbol, never a colour alone. */
export function LevelBadge({ level }: { level: Level | string | null | undefined }) {
  const { t } = useLanguage();
  if (level !== "high" && level !== "medium" && level !== "low") return null;
  return (
    <Badge tone={levelTone(level)}>
      <span aria-hidden="true">{LEVEL_SYMBOL[level]}</span>
      {t(`baselines.level.${level}`)}
    </Badge>
  );
}

/** The state of the comparison of one firewall, as a word. */
export function StateBadge({ state }: { state: string }) {
  const { t } = useLanguage();
  return <Badge tone={stateTone(state)}>{t(`baselines.state.${state}`)}</Badge>;
}

export function useWhen() {
  const { locale } = useLanguage();
  return (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleString(locale, { dateStyle: "short", timeStyle: "short" }) : "");
}
