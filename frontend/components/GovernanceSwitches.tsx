"use client";

import { ConflictNotice } from "@/components/ui/ConflictNotice";
import { InfoTip } from "@/components/ui/Tooltip";
import { useToast } from "@/components/ui/Toast";
import { useLanguage } from "@/components/LanguageProvider";
import { setBlueprintsEnabled } from "@/lib/blueprintNav";
import { setGuardedChangeEnabled, setGuardedChangeExperimentalState } from "@/lib/guardedChangeNav";
import { api, GovernanceSettings } from "@/lib/api";
import { useEditConflict } from "@/lib/editConflict";
import { announceVersion, useVersionSync } from "@/lib/versionSync";
import { useEffect, useState } from "react";

export type GovernancePart = "duties" | "features" | "guarded-change";

const TITLE: Record<GovernancePart, { title: string; info: string }> = {
  duties: { title: "sso.dutiesTitle", info: "sso.dutiesIntro" },
  features: { title: "settings.page.features", info: "settings.pageHint.features" },
  "guarded-change": { title: "settings.page.guarded-change", info: "guarded_change.settings.help" },
};

/** The switches of the governance object, one group per settings page. Each one is saved on its own the moment it is changed. */
export function GovernanceSwitches({ part }: { part: GovernancePart }) {
  const { t, errorMessage } = useLanguage();
  const toast = useToast();
  const [error, setError] = useState("");
  const [operatorsDeploy, setOperatorsDeploy] = useState(true);
  const [requireComment, setRequireComment] = useState(false);
  const [blueprintsOn, setBlueprintsOn] = useState(false);   // R20: show blueprints in the menus (default off)
  const [guardedChangeOn, setGuardedChangeOn] = useState(false);   // Guarded Change (beta) shown in the interface (default off)
  const [experimentalOn, setExperimentalOn] = useState(false);   // Guarded Change's experimental change types (default off)
  const [govVersion, setGovVersion] = useState<string | undefined>(undefined);   // R23: version of the governance settings the switches were loaded from
  const conflicts = useEditConflict();
  // Another form of the same page (the cleanup lists) writes the same governance object: follow its version, or the switches would be refused after it saved.
  useVersionSync("governance", govVersion, setGovVersion);

  function apply(g: GovernanceSettings) {
    conflicts.clear();
    setOperatorsDeploy(g.operators_may_deploy);
    setRequireComment(!!g.require_deploy_comment);
    setBlueprintsOn(!!g.blueprints_enabled);
    setGuardedChangeOn(!!g.guarded_change_enabled);
    setExperimentalOn(!!g.guarded_change_experimental_enabled);
    setGovVersion(g.version);
  }

  useEffect(() => {
    api.getGovernance().then(apply).catch((e) => setError(errorMessage(e)));
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  async function toggle(value: boolean, set: (v: boolean) => void, save: (v: boolean, version?: string) => Promise<GovernanceSettings>, announce?: (saved: GovernanceSettings) => void) {
    set(value);
    setError("");
    try {
      const saved = await save(value, govVersion);
      announceVersion("governance", govVersion, saved.version);
      setGovVersion(saved.version ?? govVersion);
      announce?.(saved);   // the menu, the palette and the pages that depend on the switch follow at once
      toast.show(t("sso.dutiesSaved"), "success");
    } catch (err) {
      set(!value);
      if (!conflicts.capture(err)) setError(errorMessage(err, "common.saveFailed"));
    }
  }

  const box = (label: string, checked: boolean, onChange: (v: boolean) => void, help?: string, indent?: boolean) => (
    <div className={`flex items-center gap-2 ${indent ? "ml-6" : ""}`}>
      <label className="flex items-center gap-2 text-sm">
        <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
        {t(label)}
      </label>
      {help && <InfoTip text={t(help)} />}
    </div>
  );

  return (
    <section id={part} className="space-y-3 rounded-xl border border-slate-200 bg-white p-5">
      <h2 className="flex items-center gap-2 text-lg font-medium">{t(TITLE[part].title)}<InfoTip text={t(TITLE[part].info)} /></h2>
      {part === "duties" && <>
        {box("sso.operatorsDeploy", operatorsDeploy, (v) => void toggle(v, setOperatorsDeploy, api.updateGovernance))}
        {box("sso.requireComment", requireComment, (v) => void toggle(v, setRequireComment, api.setRequireDeployComment))}
      </>}
      {part === "features" && box("blueprints.settings.enable", blueprintsOn, (v) => void toggle(v, setBlueprintsOn, api.setBlueprintsEnabled, (s) => setBlueprintsEnabled(!!s.blueprints_enabled)), "blueprints.settings.help")}
      {part === "guarded-change" && <>
        {box("guarded_change.settings.enable", guardedChangeOn, (v) => void toggle(v, setGuardedChangeOn, api.setGuardedChangeEnabled, (s) => setGuardedChangeEnabled(!!s.guarded_change_enabled)), "guarded_change.settings.help")}
        {(guardedChangeOn || experimentalOn) && box("guarded_change.settings.experimental", experimentalOn, (v) => void toggle(v, setExperimentalOn, api.setGuardedChangeExperimental, (s) => setGuardedChangeExperimentalState(!!s.guarded_change_experimental_enabled)), "guarded_change.settings.experimentalHelp", true)}
      </>}
      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
      {conflicts.conflict && <ConflictNotice conflict={conflicts.conflict} onReload={async () => { setError(""); apply(await api.getGovernance()); }} />}
    </section>
  );
}
