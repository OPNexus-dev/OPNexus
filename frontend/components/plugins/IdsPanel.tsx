"use client";

// IDS/IPS overview (1.46, P2, A6b; the cards of Monitoring › IDS/IPS since 1.47): one status card per firewall and the differences inside HA pairs. Read only. A part the API user
// may not read shows "Right missing" in place of its values; alert contents are never read.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Card } from "@/components/ui/Card";
import { Skeleton } from "@/components/ui/Skeleton";
import { Note, SectionCard } from "@/components/network/DnsBits";
import { IdsFleet, IdsState, SectionState, missingIdsParts } from "@/lib/plugins";
import { ReactNode } from "react";
import { FindingList, idsFindingText } from "./Findings";
import { UnreadableNotes } from "./PluginsPanel";

function Part({ state, children }: { state: SectionState | undefined; children: ReactNode }) {
  const { t } = useLanguage();
  if (state === "forbidden") return <Badge tone="warning">{t("plugins.read.forbidden")}</Badge>;
  if (state === "unavailable") return <Badge tone="neutral">{t("plugins.cell.unknown")}</Badge>;
  if (state === "skipped" || state === undefined) return <span className="text-slate-400">—</span>;
  return <>{children}</>;
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-0.5 sm:flex-row sm:items-baseline sm:gap-3">
      <dt className="shrink-0 text-xs font-medium uppercase tracking-wide text-slate-500 sm:w-40">{label}</dt>
      <dd className="min-w-0 text-sm text-slate-800 [overflow-wrap:anywhere]">{children}</dd>
    </div>
  );
}

export function idsServiceTone(s: IdsState): "success" | "danger" | "neutral" | "warning" {
  if (s.status !== "ok" && s.service === null) return "warning";
  if (s.service === "running") return "success";
  return s.enabled ? "danger" : "neutral";          // switched on but not running (stopped, unknown) is the state to look at
}

export function IdsCard({ state }: { state: IdsState }) {
  const { t } = useLanguage();
  const sec = state.sections;
  const header = state.status === "forbidden" && state.service === null ? <Badge tone="warning">{t("plugins.read.forbidden")}</Badge>
    : state.status === "unavailable" ? <Badge tone="neutral">{t("plugins.cell.unknown")}</Badge>
    : <Badge tone={idsServiceTone(state)}>{state.service ? t(`plugins.ids.service.${state.service}`) : t("plugins.ids.service.unknown")}</Badge>;
  const enabledSets = state.rulesets.filter((r) => r.enabled);
  const missing = missingIdsParts(state);
  const partNames = (parts: string[]) => parts.map((p) => t(`plugins.ids.part.${p}`)).join(", ");
  return (
    <Card className="p-5" data-testid={`ids-card-${state.host_name}`}>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h3 className="min-w-0 break-words font-medium text-slate-900">
          {state.host_name}
          {state.cluster_name && <span className="ml-2 text-xs font-normal text-slate-500">{state.cluster_name}</span>}
        </h3>
        {header}
      </div>
      {missing.timeout.length > 0 && (
        <p className="mb-3 text-sm text-[rgb(var(--tone-warning-text))]" data-testid={`ids-partial-timeout-${state.host_name}`}>{t("plugins.ids.partialTimeout", { parts: partNames(missing.timeout) })}</p>
      )}
      {missing.other.length > 0 && (
        <p className="mb-3 text-sm text-[rgb(var(--tone-warning-text))]" data-testid={`ids-partial-other-${state.host_name}`}>{t("plugins.ids.partialOther", { parts: partNames(missing.other) })}</p>
      )}
      <dl className="space-y-2">
        <Row label={t("plugins.ids.mode")}>
          <Part state={sec.settings}>
            {state.mode === "ips" || state.mode === "ids" ? t(`plugins.ids.modeValue.${state.mode}`, { name: state.mode_name }) : "—"}
            {state.enabled === false && <span className="ml-2 text-slate-500">{t("plugins.ids.switchedOff")}</span>}
          </Part>
        </Row>
        <Row label={t("plugins.ids.interfaces")}><Part state={sec.settings}>{state.interfaces.length ? state.interfaces.join(", ") : "—"}</Part></Row>
        <Row label={t("plugins.ids.matcher")}><Part state={sec.settings}>{[state.pattern_matcher, state.detect_profile].filter(Boolean).join(" / ") || "—"}</Part></Row>
        <Row label={t("plugins.ids.rulesets")}>
          <Part state={sec.rulesets}>
            {t("plugins.ids.rulesetsValue", { enabled: state.rulesets_enabled ?? 0, total: state.rulesets_total ?? 0 })}
            {!!state.rulesets_not_downloaded && <Badge tone="warning" className="ml-2">{t("plugins.ids.notDownloaded", { n: state.rulesets_not_downloaded })}</Badge>}
          </Part>
        </Row>
        <Row label={t("plugins.ids.updated")}>
          <Part state={sec.rulesets}>
            {state.rules_updated ? t("plugins.ids.updatedValue", { date: state.rules_updated, n: state.rules_age_days ?? 0 }) : "—"}
            {state.update_scheduled === false && <Badge tone="neutral" className="ml-2">{t("plugins.ids.noSchedule")}</Badge>}
          </Part>
        </Row>
        <Row label={t("plugins.ids.rules")}><Part state={sec.rules}>{state.rules_enabled === null ? "—" : state.rules_enabled.toLocaleString()}</Part></Row>
        <Row label={t("plugins.ids.policies")}>
          <Part state={sec.policies}>{t("plugins.ids.policiesValue", { enabled: state.policies_enabled ?? 0, total: state.policies_total ?? 0, drop: state.policies_drop ?? 0 })}</Part>
        </Row>
      </dl>
      {enabledSets.length > 0 && (
        <details className="mt-3 text-sm">
          <summary className="cursor-pointer font-medium text-slate-600">{t("plugins.ids.setList", { n: enabledSets.length })}</summary>
          <ul className="mt-2 space-y-1 text-slate-600">
            {enabledSets.map((r) => (
              <li key={r.filename} className="flex flex-wrap justify-between gap-x-3 [overflow-wrap:anywhere]">
                <span>{r.name}</span><span className="text-xs text-slate-500">{r.updated ?? t("plugins.ids.neverDownloaded")}</span>
              </li>
            ))}
          </ul>
        </details>
      )}
    </Card>
  );
}

export function IdsPanel({ fleet, error }: { fleet: IdsFleet | null; error: boolean }) {
  const { t } = useLanguage();
  if (error) return <Note tone="warning" testId="ids-failed">{t("plugins.loadFailed")}</Note>;
  if (!fleet) return <div className="p-5"><Skeleton className="h-32 w-full" /></div>;
  const items = fleet.findings.map((f, i) => ({ key: `${f.kind}:${f.host_ids.join(",")}:${i}`, text: idsFindingText(t, f, fleet.stale_days), cluster: f.cluster_name }));
  return (
    <div>
      <SectionCard id="ids-findings" title={t("plugins.ids.findingsTitle")} info={t("plugins.ids.findingsInfo")}>
        {items.length > 0 ? <FindingList items={items} testId="ids-findings-list" /> : <Note testId="ids-findings-none">{t("plugins.ids.findingsNone")}</Note>}
      </SectionCard>
      <UnreadableNotes hosts={fleet.hosts.filter((h) => h.status !== "ok")} privilege={fleet.privilege} />
      {fleet.hosts.length === 0 ? <Note>{t("plugins.noHosts")}</Note> : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2 2xl:grid-cols-3" data-testid="ids-cards">
          {fleet.hosts.map((h) => <IdsCard key={h.host_id} state={h} />)}
        </div>
      )}
    </div>
  );
}
