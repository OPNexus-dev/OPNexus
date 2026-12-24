"use client";

import clsx from "clsx";
import { CheckCircle2, Network } from "lucide-react";
import Link from "next/link";
import { ReactNode } from "react";
import { Card } from "@/components/ui/Card";
import { InfoTip } from "@/components/ui/Tooltip";
import { type Language } from "@/lib/i18n";

type Translate = (key: string, params?: Record<string, string | number>) => string;

/** A tile of the top row. Without `href` it is not a link (the card it would point to is not on the page). */
export function SummaryTile({ label, value, icon: Icon, tone, href }: { label: string; value: number | string; icon: typeof Network; tone: string; href?: string }) {
  const body = (
    <Card className={clsx("flex h-full items-center gap-3 p-3 sm:p-4", href && "transition-colors hover:border-slate-300")}>
      <span className={`hidden rounded-xl p-2.5 sm:block ${tone}`}>
        <Icon size={20} aria-hidden="true" />
      </span>
      <span className="min-w-0">
        <strong className="block text-xl tabular-nums text-slate-900">{value}</strong>
        <span className="block text-xs text-slate-500">{label}</span>
      </span>
    </Card>
  );
  if (!href) return <div className="block rounded-2xl">{body}</div>;
  return <Link href={href} className="block rounded-2xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500">{body}</Link>;
}

export function SectionCard({ title, icon: Icon, children, id }: { title: string; icon: typeof Network; children: ReactNode; id?: string }) {
  return (
    <Card id={id} className="min-w-0 scroll-mt-4 p-5">
      <h2 className="mb-4 flex items-center gap-2 text-sm font-semibold uppercase tracking-wide text-slate-500">
        <Icon size={16} />
        {title}
      </h2>
      {children}
    </Card>
  );
}

export function timeAgo(iso: string, language: Language, t: Translate): string {
  const diffMs = Date.now() - new Date(iso).getTime();
  const minutes = Math.round(diffMs / 60000);
  if (minutes < 1) return t("dashboard.justNow");
  if (minutes < 60) return t("dashboard.minutesAgo", { count: minutes });
  const hours = Math.round(minutes / 60);
  if (hours < 24) return t("dashboard.hoursAgo", { count: hours });
  return new Date(iso).toLocaleDateString(language === "en" ? "en-GB" : "de-DE");
}

export function certProblemLabel(context: Record<string, unknown>, t: Translate): string {
  const name = (context.common_name as string) || (context.cert_descr as string) || t("dashboard.certificate");
  const days = context.days_until_expiry as number | undefined;
  if (context.status === "expired") return t("dashboard.certExpired", { name });
  if (typeof days === "number") return t("dashboard.certExpiresIn", { name, count: days });
  return t("dashboard.certExpiresSoon", { name });
}

/** An empty card is one calm line (a tick and the sentence), the longer explanation sits behind the info sign. */
export function QuietLine({ text, info }: { text: string; info?: string }) {
  return (
    <p className="flex items-center gap-2 text-sm text-slate-600">
      <CheckCircle2 size={16} aria-hidden="true" className="shrink-0 text-emerald-700" />
      <span>{text}</span>
      {info && <InfoTip text={info} />}
    </p>
  );
}
