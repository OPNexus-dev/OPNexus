"use client";

// The sentences for the differences inside HA pairs (plugins and IDS), shared by the page and the cluster view. Read only: nothing here changes a firewall.
import { useLanguage } from "@/components/LanguageProvider";
import { IdsFinding, PairFinding, splitFindingHosts } from "@/lib/plugins";
import { AlertTriangle } from "lucide-react";

export function pairFindingText(t: (key: string, params?: Record<string, string | number>) => string, f: PairFinding): string {
  const s = splitFindingHosts(f);
  switch (f.kind) {
    case "missing": return t("plugins.pair.missing", { plugin: f.plugin, on: s.on.join(", "), off: s.off.join(", ") });
    case "version": return t("plugins.pair.version", { plugin: f.plugin, versions: s.versions });
    case "locked": return t("plugins.pair.locked", { plugin: f.plugin, locked: s.locked.join(", "), unlocked: s.unlocked.join(", ") });
    default: return t("plugins.pair.unreadable", { hosts: f.hosts.map((h) => h.host_name).join(", ") });
  }
}

export function idsFindingText(t: (key: string, params?: Record<string, string | number>) => string, f: IdsFinding, staleDays: number): string {
  return t(`plugins.ids.finding.${f.kind}`, { hosts: f.host_names.join(", "), days: staleDays });
}

export function FindingList({ items, testId }: { items: { key: string; text: string; cluster?: string | null }[]; testId?: string }) {
  const { t } = useLanguage();
  return (
    <ul className="divide-y divide-slate-100" data-testid={testId}>
      {items.map((item) => (
        <li key={item.key} className="flex items-start gap-2 px-5 py-2.5 text-sm text-slate-700">
          <AlertTriangle size={15} aria-hidden="true" className="mt-0.5 shrink-0 text-[rgb(var(--tone-warning-text))]" />
          <span className="min-w-0 [overflow-wrap:anywhere]">
            {item.cluster && <strong className="mr-1.5 font-medium text-slate-900">{t("plugins.pair.cluster", { name: item.cluster })}</strong>}
            {item.text}
          </span>
        </li>
      ))}
    </ul>
  );
}
