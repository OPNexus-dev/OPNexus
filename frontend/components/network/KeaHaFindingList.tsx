"use client";

import { useLanguage } from "@/components/LanguageProvider";
import { Badge, BadgeTone } from "@/components/ui/Badge";
import { KeaHaFinding, keaHaDetails, keaHaKey } from "@/lib/dhcp";

const TONE: Record<KeaHaFinding["severity"], BadgeTone> = { error: "danger", warning: "warning", info: "info" };

/** The findings of the Kea HA checks: what was found with its details, what could not be decided with the reason, a folded list of the passed ones. */
export function KeaHaFindingList({ findings, testId }: { findings: KeaHaFinding[]; testId: string }) {
  const { t } = useLanguage();
  const found = findings.filter((f) => f.passed === false);
  const undecided = findings.filter((f) => f.passed === null);
  const passed = findings.filter((f) => f.passed === true);
  return (
    <div data-testid={testId}>
      {found.length > 0 && (
        <ul data-testid={`${testId}-found`}>
          {found.map((f) => (
            <li key={f.id} className="border-b border-slate-100 py-2 last:border-0" data-testid={`kea-ha-${keaHaKey(f.id)}`}>
              <div className="flex flex-wrap items-center gap-2 px-5">
                <Badge tone={TONE[f.severity]}>{t(`network.dhcp.checks.severity.${f.severity}`)}</Badge>
                <span className="text-sm font-medium text-slate-800">{t(`network.dhcp.keaHa.checks.${keaHaKey(f.id)}.title`)}</span>
              </div>
              <p className="px-5 pt-1 text-xs text-slate-500">{t(`network.dhcp.keaHa.checks.${keaHaKey(f.id)}.text`)}</p>
              {keaHaDetails(f).map(([key, params], i) => (
                <p key={i} className="px-5 pt-1 font-mono text-xs text-slate-700">
                  {t(key, params)}
                </p>
              ))}
            </li>
          ))}
        </ul>
      )}
      {undecided.length > 0 && (
        <ul data-testid={`${testId}-undecided`}>
          {undecided.map((f) => (
            <li key={f.id} className="border-b border-slate-100 py-2 last:border-0" data-testid={`kea-ha-${keaHaKey(f.id)}`}>
              <div className="flex flex-wrap items-center gap-2 px-5">
                <Badge tone="neutral">{t("network.dhcp.checks.undecided")}</Badge>
                <span className="text-sm font-medium text-slate-800">{t(`network.dhcp.keaHa.checks.${keaHaKey(f.id)}.title`)}</span>
              </div>
              <p className="px-5 pt-1 text-xs text-slate-600">{t(`network.dhcp.keaHa.reason.${String(f.params.reason ?? "unknown")}`)}</p>
            </li>
          ))}
        </ul>
      )}
      {passed.length > 0 && (
        <details className="border-t border-slate-100 px-5 py-2" data-testid={`${testId}-passed`}>
          <summary className="cursor-pointer text-sm text-slate-600">{t("network.dhcp.checks.passedSummary", { n: passed.length })}</summary>
          <ul className="pt-1">
            {passed.map((f) => (
              <li key={f.id} className="py-0.5 text-sm text-slate-600">
                <Badge tone="success">{t("network.dhcp.checks.ok")}</Badge> {t(`network.dhcp.keaHa.checks.${keaHaKey(f.id)}.title`)}
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}
