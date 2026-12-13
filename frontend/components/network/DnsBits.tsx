"use client";

// Small parts shared by the DNS view (DnsPanel: one firewall, DnsFleet: all firewalls), 1.44 (WP-12b).
import { useLanguage } from "@/components/LanguageProvider";
import { Badge, badgeToneClasses } from "@/components/ui/Badge";
import { Card } from "@/components/ui/Card";
import { InfoTip } from "@/components/ui/Tooltip";
import { ageParts, ageSeconds, readErrorKey } from "@/lib/dns";
import clsx from "clsx";
import { ReactNode, useEffect, useState } from "react";

/** "Now" for relative times; ticks every 30 seconds so "3 min ago" does not stand still on a page that stays open. */
export function useNow(intervalMs = 30_000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(id);
  }, [intervalMs]);
  return now;
}

/** "3 min ago" for the time of the last reading, or "Not read yet". */
export function ageText(t: (key: string, params?: Record<string, string | number>) => string, fetchedAt: string | null | undefined, now: number): string {
  const seconds = ageSeconds(fetchedAt, now);
  if (seconds === null) return t("network.dns.neverRead");
  const { unit, n } = ageParts(seconds);
  return t(`network.dns.age.${unit}`, { n });
}

/** The reason of a failed reading in words (the three codes the server knows; anything else counts as unreadable). */
export function readErrorText(t: (key: string) => string, error: string | null): string {
  const key = readErrorKey(error);
  return key ? t(`network.dns.readError.${key}`) : "";
}

/** Badge "last reading failed" with the reason as a tooltip text; nothing when the last reading worked. */
export function ReadErrorBadge({ error }: { error: string | null }) {
  const { t } = useLanguage();
  if (!error) return null;
  return (
    <span className="inline-flex items-center gap-1">
      <Badge tone="warning">{t("network.dns.lastFailed")}</Badge>
      <InfoTip text={t("network.dns.lastFailedInfo", { reason: readErrorText(t, error) })} label={t("network.dns.lastFailed")} />
    </span>
  );
}

/** Card of one section: heading (with an optional tooltip), an optional action on the right, then the body. */
export function SectionCard({ id, title, info, action, children }: { id: string; title: string; info?: string; action?: ReactNode; children: ReactNode }) {
  return (
    <Card id={id} className="mb-4 scroll-mt-4 overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-5 py-3">
        <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-700">
          {title}
          {info && <InfoTip text={info} label={title} />}
        </h2>
        {action}
      </div>
      {children}
    </Card>
  );
}

/** A note inside a card (not available, empty, no right). */
export function Note({ children, tone = "neutral", testId }: { children: ReactNode; tone?: "neutral" | "warning"; testId?: string }) {
  return (
    <p className={clsx("px-5 py-4 text-sm", tone === "warning" ? "text-[rgb(var(--tone-warning-text))]" : "text-slate-500")} data-testid={testId}>
      {children}
    </p>
  );
}

/** Chip that scrolls to a section of the page; the count is optional. */
export function JumpChip({ target, label, count }: { target: string; label: string; count?: number }) {
  return (
    <button
      type="button"
      onClick={() => document.getElementById(target)?.scrollIntoView?.({ behavior: "smooth", block: "start" })}
      className={clsx(
        "inline-flex min-h-7 items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-sm hover:brightness-95",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 [@media(pointer:coarse)]:min-h-11",
        badgeToneClasses.neutral
      )}
    >
      {count !== undefined && <strong className="font-semibold tabular-nums">{count}</strong>}
      <span>{label}</span>
    </button>
  );
}

/** On/off switch as a badge (read-only display of a setting). */
export function OnOff({ value }: { value: boolean }) {
  const { t } = useLanguage();
  return <Badge tone={value ? "success" : "neutral"}>{value ? t("network.dns.on") : t("network.dns.off")}</Badge>;
}
