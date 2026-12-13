"use client";

// Card "Consistency" of the DNS fleet view (1.44, WP-19): hints from comparing the cached DNS entries of all firewalls (GET /dns/consistency).
// Hints only: nothing here changes a firewall, and a difference can be intended (split horizon), so the card says what it sees and never asks for
// anything. It reads the database on the server, not the firewalls.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Skeleton } from "@/components/ui/Skeleton";
import { InfoTip } from "@/components/ui/Tooltip";
import { api, ApiError } from "@/lib/api";
import { DnsConsistency as Report, DnsFinding, findingKey, findingLines } from "@/lib/dns";
import { useEffect, useState } from "react";
import { Note, SectionCard } from "./DnsBits";

function Finding({ finding, report }: { finding: DnsFinding; report: Report }) {
  const { t } = useLanguage();
  const title = t(`network.dns.consistency.finding.${finding.code}`, { name: finding.name, rr: finding.rr });
  return (
    <li className="px-5 py-3" data-testid="dns-finding" data-code={finding.code}>
      <div className="flex flex-wrap items-center gap-2 text-sm font-medium text-slate-800">
        <Badge tone="info">{t("network.dns.consistency.hint")}</Badge>
        <span className="[overflow-wrap:anywhere]">{title}</span>
        <InfoTip text={t(`network.dns.consistency.explain.${finding.code}`)} label={title} />
      </div>
      <ul className="mt-1.5 space-y-0.5 text-sm text-slate-600">
        {findingLines(finding, report).map((line) => (
          <li key={`${line.hostId}|${line.value}`} className="[overflow-wrap:anywhere]">
            {t(`network.dns.consistency.entry.${finding.code}`, {
              host: line.hostName ?? t("network.dns.consistency.unknownHost"),
              value: line.value || t("network.dns.consistency.allDomains"),
            })}
          </li>
        ))}
      </ul>
    </li>
  );
}

export function DnsConsistency() {
  const { t } = useLanguage();
  const [report, setReport] = useState<Report | null>(null);
  const [error, setError] = useState<"forbidden" | "failed" | null>(null);

  useEffect(() => {
    let cancelled = false;
    api
      .getDnsConsistency()
      .then((r) => !cancelled && setReport(r))
      .catch((e) => !cancelled && setError(e instanceof ApiError && e.status === 403 ? "forbidden" : "failed"));
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <SectionCard id="dns-consistency" title={t("network.dns.consistency.title")} info={t("network.dns.consistency.info")}>
      {error === "forbidden" ? <Note tone="warning" testId="dns-consistency-forbidden">{t("network.dns.forbidden")}</Note>
        : error === "failed" ? <Note tone="warning" testId="dns-consistency-failed">{t("network.dns.loadFailed")}</Note>
        : report === null ? <div className="p-5"><Skeleton className="h-16 w-full" /></div>
        : (
          <>
            {report.findings.length > 0
              ? <ul className="divide-y divide-slate-200" aria-label={t("network.dns.consistency.title")}>{report.findings.map((f) => <Finding key={findingKey(f)} finding={f} report={report} />)}</ul>
              : report.checked.length === 0
                ? <Note testId="dns-consistency-nothing-read">{t("network.dns.consistency.nothingRead")}</Note>
                : <Note testId="dns-consistency-none">{t("network.dns.consistency.none", { n: report.checked.length })}</Note>}
            {(report.rules_not_checked ?? []).includes("override_hits_central_alias") && (
              <Note testId="dns-consistency-rule-not-checked">{t("network.dns.consistency.ruleNotChecked.override_hits_central_alias")}</Note>
            )}
            {report.unchecked.length > 0 && (
              <Note tone="warning" testId="dns-consistency-unchecked">{t("network.dns.consistency.unchecked", { names: report.unchecked.map((h) => h.host_name).join(", ") })}</Note>
            )}
          </>
        )}
    </SectionCard>
  );
}
