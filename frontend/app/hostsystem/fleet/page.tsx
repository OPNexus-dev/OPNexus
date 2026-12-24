"use client";

import { LayoutGrid } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { FleetSettingsMatrix, rowLabel } from "@/components/FleetSettingsMatrix";
import { SettingRolloutDialog } from "@/components/settings/SettingRolloutDialog";
import { SettingRolloutsPanel } from "@/components/settings/SettingRolloutsPanel";
import { Tabs } from "@/components/ui/Tabs";
import { EmptyState } from "@/components/ui/EmptyState";
import { FilterBar } from "@/components/ui/FilterBar";
import { PageHeader } from "@/components/ui/PageHeader";
import { Skeleton } from "@/components/ui/Skeleton";
import { StatChip } from "@/components/ui/StatChip";
import { api, ApiError } from "@/lib/api";
import {
  FLEET_AREAS, FleetMatrix, FleetRow, differsAmong, hostFilterOptions, hostMatches, orderHosts, sortRows, visibleRows,
} from "@/lib/fleetSettings";
import { Rollout, hostsWithEntry, rolloutKeyOfRow, settingKindOfRow } from "@/lib/settingRollout";
import { usePermitted } from "@/lib/usePermissions";
import { usePresentation } from "@/lib/usePresentation";

/**
 * Fleet settings (1.47, A-7): which firewall has which system setting, side by side, from the newest stored configuration of every firewall (nothing is asked
 * of a firewall, nothing is written). One toolbar and one matrix, nothing below it: the page stays at two blocks however many firewalls there are
 * (filters by pair or group, "only differences", a reference firewall as the target value). The user and group rows are personal data: they come from their
 * own route and only for an account with `hosts.accounts`; without it the page shows a lock with the reason in their place.
 */
export default function FleetSettingsPage() {
  const { t, errorMessage } = useLanguage();
  const presenting = usePresentation();
  const mayAccounts = usePermitted("hosts.accounts");
  const [matrix, setMatrix] = useState<FleetMatrix | null>(null);
  const [accounts, setAccounts] = useState<FleetRow[] | null>(null);
  const [accountsDenied, setAccountsDenied] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [accountsError, setAccountsError] = useState<string | null>(null);
  const [reference, setReference] = useState("");
  const [area, setArea] = useState("");
  const [firewalls, setFirewalls] = useState("");
  const [query, setQuery] = useState("");
  const [onlyDifferences, setOnlyDifferences] = useState(false);
  const [tab, setTab] = useState<"matrix" | "rollouts">("matrix");
  const [rollout, setRollout] = useState<{ row: FleetRow; mode: "apply" | "remove" } | null>(null);
  const [highlight, setHighlight] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    let active = true;
    api.getFleetSettings(reference || undefined)
      .then((data) => { if (active) { setMatrix(data); setError(null); } })
      .catch((e) => { if (active) setError(errorMessage(e, "fleetSettings.loadFailed")); });
    return () => { active = false; };
  }, [reference, errorMessage]);

  useEffect(() => {
    if (mayAccounts !== true) return;       // unknown yet, or not held: nothing is asked (the server would refuse; the lock explains)
    let active = true;
    api.getFleetAccounts(reference || undefined)
      .then((data) => { if (active) { setAccounts(data.rows); setAccountsError(null); } })
      .catch((e) => {
        if (!active) return;
        if (e instanceof ApiError && e.status === 403) setAccountsDenied(true);
        else setAccountsError(errorMessage(e, "fleetSettings.accountsFailed"));
      });
    return () => { active = false; };
  }, [mayAccounts, reference, errorMessage]);

  const lockedAccounts = mayAccounts === false || accountsDenied;
  const ordered = useMemo(() => orderHosts((matrix?.hosts ?? []).filter((h) => hostMatches(h, firewalls))), [matrix, firewalls]);
  const hostIds = useMemo(() => new Set(ordered.map((h) => h.id)), [ordered]);
  const allRows = useMemo(() => sortRows([...(matrix?.rows ?? []), ...(lockedAccounts ? [] : accounts ?? [])]), [matrix, accounts, lockedAccounts]);
  const rows = useMemo(
    () => visibleRows(allRows, { area, query, onlyDifferences, hostIds }, (row) => rowLabel(row, t, presenting)),
    [allRows, area, query, onlyDifferences, hostIds, t, presenting],
  );
  const differing = useMemo(() => rows.filter((row) => differsAmong(row, hostIds)).length, [rows, hostIds]);
  const filtersActive = !!(area || firewalls || query || onlyDifferences);
  const noBackup = ordered.filter((h) => h.backup.state !== "ok").length;
  const referenceState = matrix?.reference?.state;

  if (!matrix && !error) {
    return (
      <div>
        <PageHeader title={t("fleetSettings.title")} info={t("fleetSettings.info")} />
        <Skeleton className="h-64 w-full" />
      </div>
    );
  }
  if (!matrix) {
    return (
      <div>
        <PageHeader title={t("fleetSettings.title")} info={t("fleetSettings.info")} />
        <p role="alert" className="text-sm text-[rgb(var(--tone-danger-text))]">{error}</p>
      </div>
    );
  }
  if (matrix.hosts.length === 0) {
    return (
      <div>
        <PageHeader title={t("fleetSettings.title")} info={t("fleetSettings.info")} />
        <EmptyState icon={LayoutGrid} title={t("fleetSettings.empty.hosts")} />
      </div>
    );
  }

  const options = hostFilterOptions(matrix.hosts);
  const tabs = (
    <Tabs items={[{ key: "matrix", label: t("fleetSettings.tabs.matrix") }, { key: "rollouts", label: t("fleetSettings.tabs.rollouts") }]} active={tab} onChange={(key) => setTab(key as "matrix" | "rollouts")} />
  );
  function rolloutDone(job: Rollout | null) {
    setRollout(null);
    setHighlight(job?.id ?? null);
    setReloadKey((n) => n + 1);
    setTab("rollouts");
  }
  const truncated = [...matrix.truncated];
  const legend = matrix.reference && referenceState === "ok" ? t("fleetSettings.legend.reference") : t("fleetSettings.legend.majority");
  if (tab === "rollouts") {
    return (
      <div className="space-y-3">
        <PageHeader title={t("fleetSettings.title")} info={t("fleetSettings.info")} />
        {tabs}
        <SettingRolloutsPanel highlightJobId={highlight} reloadKey={reloadKey} />
      </div>
    );
  }
  return (
    <div className="space-y-3">
      <PageHeader title={t("fleetSettings.title")} info={t("fleetSettings.info")} />
      {tabs}
      <FilterBar
        search={{ value: query, onChange: setQuery, label: t("fleetSettings.searchLabel"), placeholder: t("fleetSettings.searchPlaceholder") }}
        filters={[
          { key: "area", label: t("fleetSettings.area.label"), value: area, onChange: setArea, allLabel: t("fleetSettings.area.all"), options: FLEET_AREAS.map((a) => ({ value: a, label: t(`fleetSettings.areas.${a}`) })) },
          { key: "firewalls", label: t("fleetSettings.firewalls.label"), value: firewalls, onChange: setFirewalls, allLabel: t("fleetSettings.firewalls.all"),
            options: options.map((o) => ({ value: o.value, label: t(o.kind === "cluster" ? "fleetSettings.firewalls.cluster" : "fleetSettings.firewalls.group", { name: o.name }) })) },
          { key: "reference", label: t("fleetSettings.reference.label"), value: reference, onChange: setReference, allLabel: t("fleetSettings.reference.none"),
            options: matrix.hosts.filter((h) => h.backup.state === "ok").map((h) => ({ value: h.id, label: h.name })) },
        ]}
        segment={(
          <label className="inline-flex min-h-[2.5rem] items-center gap-2 text-sm text-slate-700 [@media(pointer:coarse)]:min-h-11">
            <input type="checkbox" checked={onlyDifferences} onChange={(e) => setOnlyDifferences(e.target.checked)} className="h-4 w-4 rounded border-slate-300" />
            {t("fleetSettings.onlyDiffs")}
          </label>
        )}
        trailing={(
          <>
            <StatChip count={rows.length} label={t("fleetSettings.counts.settings", { n: rows.length })} />
            <StatChip count={differing} label={t("fleetSettings.counts.differing", { n: differing })} tone="warning" />
          </>
        )}
        onReset={filtersActive ? () => { setArea(""); setFirewalls(""); setQuery(""); setOnlyDifferences(false); } : undefined}
      />
      <div className="space-y-1 text-sm text-slate-600" aria-live="polite">
        <p>{legend}{allRows.some((r) => r.tie) && ` ${t("fleetSettings.legend.tie")}`}</p>
        {matrix.reference && referenceState !== "ok" && <p role="status">{t("fleetSettings.reference.unusable")}</p>}
        {noBackup > 0 && <p role="status">{t("fleetSettings.notice.noBackups", { n: noBackup })}</p>}
        {truncated.map((kind) => <p key={kind} role="status">{t("fleetSettings.truncated", { max: 500, kind: t(`fleetSettings.kinds.${kind}`) })}</p>)}
        {accountsError && <p role="alert" className="text-[rgb(var(--tone-danger-text))]">{accountsError}</p>}
      </div>
      {rows.length === 0 && !(lockedAccounts && (area === "" || area === "accounts")) ? (
        <EmptyState icon={LayoutGrid} title={t("fleetSettings.empty.rows")} />
      ) : (
        <FleetSettingsMatrix
          hosts={ordered}
          rows={rows}
          areas={area ? FLEET_AREAS.filter((a) => a === area) : FLEET_AREAS}
          referenceId={matrix.reference && referenceState === "ok" ? matrix.reference.host_id : null}
          lockedAccounts={lockedAccounts && (area === "" || area === "accounts")}
          masked={presenting}
          onRollout={(row, mode) => setRollout({ row, mode })}
        />
      )}
      {rollout && settingKindOfRow(rollout.row) && rolloutKeyOfRow(rollout.row) && (
        <SettingRolloutDialog
          kind={settingKindOfRow(rollout.row)!}
          settingKey={rolloutKeyOfRow(rollout.row)!}
          label={rowLabel(rollout.row, t, presenting)}
          mode={rollout.mode}
          hosts={matrix.hosts}
          holders={hostsWithEntry(rollout.row)}
          referenceId={matrix.reference && referenceState === "ok" ? matrix.reference.host_id : null}
          onClose={() => setRollout(null)}
          onDone={rolloutDone}
        />
      )}
    </div>
  );
}
