"use client";

import { Button } from "@/components/ui/Button";
import { ConflictNotice } from "@/components/ui/ConflictNotice";
import { Input, Select } from "@/components/ui/Field";
import { InfoTip } from "@/components/ui/Tooltip";
import { useToast } from "@/components/ui/Toast";
import { setBlueprintsEnabled } from "@/lib/blueprintNav";
import { api, GovernanceSettings, OidcRoleMapping, OidcSettings, RoleInfo } from "@/lib/api";
import { useLanguage } from "@/components/LanguageProvider";
import { useEditConflict } from "@/lib/editConflict";
import { useDirty } from "@/lib/useDirty";
import { useUnsavedGuard } from "@/lib/unsavedGuard";
import { maskDisplayText } from "@/lib/presentation";
import { announceVersion, useVersionSync } from "@/lib/versionSync";
import { roleLabel } from "@/lib/roles";
import { ArrowDown, ArrowUp, Plus, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";

function move<T>(list: T[], index: number, by: number): T[] {
  const next = list.slice();
  [next[index], next[index + by]] = [next[index + by], next[index]];
  return next;
}

/** Single sign-on (OpenID Connect) and separation of duties. Admin only: renders nothing for other roles. */
export function OidcSection() {
  const { t, errorMessage } = useLanguage();
  const toast = useToast();
  const [cfg, setCfg] = useState<OidcSettings | null>(null);
  const [hidden, setHidden] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState<"save" | "test" | null>(null);
  const [enabled, setEnabled] = useState(false);
  const [name, setName] = useState("SSO");
  const [issuer, setIssuer] = useState("");
  const [clientId, setClientId] = useState("");
  const [secret, setSecret] = useState("");
  const [scopes, setScopes] = useState("openid profile email");
  const [claim, setClaim] = useState("groups");
  const [mappings, setMappings] = useState<OidcRoleMapping[]>([]);
  const [roles, setRoles] = useState<RoleInfo[]>([]);
  const [operatorsDeploy, setOperatorsDeploy] = useState(true);
  const [requireComment, setRequireComment] = useState(false);
  const [blueprintsOn, setBlueprintsOn] = useState(false);   // R20: show blueprints in the menus (default off)
  const [govVersion, setGovVersion] = useState<string | undefined>(undefined);   // R23: version of the governance settings the two switches were loaded from
  const { conflict, capture, clear } = useEditConflict();
  const duties = useEditConflict();
  // Another form of this page (the cleanup lists) writes the same governance object: follow its version, or the switches would be refused after it saved.
  useVersionSync("governance", govVersion, setGovVersion);

  const dirty = useDirty({ enabled, name, issuer, clientId, secret, scopes, claim, mappings }, cfg);

  useUnsavedGuard(dirty);

  function apply(d: OidcSettings) {
    clear();
    setCfg(d);
    setEnabled(d.enabled);
    setName(d.display_name);
    setIssuer(d.issuer ?? "");
    setClientId(d.client_id ?? "");
    setSecret("");
    setScopes(d.scopes);
    setClaim(d.groups_claim);
    setMappings(d.role_mappings ?? [
      ...(d.admin_group ? [{ group: d.admin_group, role: "admin" }] : []),
      ...(d.operator_group ? [{ group: d.operator_group, role: "operator" }] : []),
      ...(d.read_only_group ? [{ group: d.read_only_group, role: "read_only" }] : []),
    ]);
  }

  function applyDuties(g: GovernanceSettings) {
    duties.clear();
    setOperatorsDeploy(g.operators_may_deploy);
    setRequireComment(!!g.require_deploy_comment);
    setBlueprintsOn(!!g.blueprints_enabled);
    setGovVersion(g.version);
  }

  useEffect(() => {
    api.getOidcSettings().then(apply).catch(() => setHidden(true));
    api.listRoles().then(setRoles).catch(() => {});
    api.getGovernance().then(applyDuties).catch(() => {});
  }, []);

  if (hidden) return null;

  async function save(e?: React.FormEvent) {
    e?.preventDefault();
    setBusy("save");
    setError("");
    try {
      apply(await api.updateOidcSettings({
        enabled, display_name: name, issuer, client_id: clientId, scopes, groups_claim: claim,
        role_mappings: mappings.filter((m) => m.group.trim()).map((m) => ({ group: m.group.trim(), role: m.role })), ...(secret ? { client_secret: secret } : {}),
        ...(cfg?.version ? { expected_version: cfg.version } : {}),
      }));
      toast.show(t("sso.saved"), "success");
      return true;
    } catch (err) {
      if (!capture(err)) setError(errorMessage(err, "common.saveFailed"));
      return false;
    } finally {
      setBusy(null);
    }
  }

  async function test() {
    if (!(await save())) return;
    setBusy("test");
    try {
      await api.testOidc();
      toast.show(t("sso.testOk"), "success");
    } catch (err) {
      setError(errorMessage(err, "sso.testFailed"));
    } finally {
      setBusy(null);
    }
  }

  async function toggleDuties(value: boolean) {
    setOperatorsDeploy(value);
    try {
      const saved = await api.updateGovernance(value, govVersion);
      announceVersion("governance", govVersion, saved.version);
      setGovVersion(saved.version ?? govVersion);
      toast.show(t("sso.dutiesSaved"), "success");
    } catch (err) {
      setOperatorsDeploy(!value);
      if (!duties.capture(err)) setError(errorMessage(err, "common.saveFailed"));
    }
  }

  async function toggleComment(value: boolean) {
    setRequireComment(value);
    try {
      const saved = await api.setRequireDeployComment(value, govVersion);
      announceVersion("governance", govVersion, saved.version);
      setGovVersion(saved.version ?? govVersion);
      toast.show(t("sso.dutiesSaved"), "success");
    } catch (err) {
      setRequireComment(!value);
      if (!duties.capture(err)) setError(errorMessage(err, "common.saveFailed"));
    }
  }

  async function toggleBlueprints(value: boolean) {
    setBlueprintsOn(value);
    try {
      const saved = await api.setBlueprintsEnabled(value, govVersion);
      announceVersion("governance", govVersion, saved.version);
      setGovVersion(saved.version ?? govVersion);
      setBlueprintsEnabled(!!saved.blueprints_enabled);   // the menu, the palette and the hosts page follow at once
      toast.show(t("sso.dutiesSaved"), "success");
    } catch (err) {
      setBlueprintsOn(!value);
      if (!duties.capture(err)) setError(errorMessage(err, "common.saveFailed"));
    }
  }

  // Presentation mode replaces the address of this server (the page is shown to others): the real one is not for a screenshot.
  const redirectUri = typeof window === "undefined" ? "" : maskDisplayText(`${window.location.origin}/api/auth/oidc/callback`);
  const field = (label: string, value: string, set: (v: string) => void, extra?: { placeholder?: string; type?: string }) => (
    <label className="block text-sm">
      <span className="mb-1 block font-medium text-slate-700">{label}</span>
      <Input value={value} onChange={(e) => set(e.target.value)} placeholder={extra?.placeholder} type={extra?.type} autoComplete="off" />
    </label>
  );

  return (
    <>
      <section id="sso" className="scroll-mt-4 space-y-4 rounded-xl border border-slate-200 bg-white p-5">
        <h2 className="flex items-center gap-2 text-lg font-medium">
          {t("sso.title")}
          <InfoTip text={t("sso.intro")} />
        </h2>
        <form onSubmit={save} className="space-y-4">
          <label className="flex items-center gap-2 text-sm font-medium">
            <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
            {t("sso.enable")}
          </label>
          <fieldset disabled={!enabled} className="space-y-3 disabled:opacity-50">
            <p className="rounded-md bg-slate-50 p-2 text-xs text-slate-600">
              {t("sso.redirectHint")} <code className="break-all font-mono">{redirectUri}</code>
            </p>
            <div className="grid grid-cols-2 gap-3">
              {field(t("sso.name"), name, setName)}
              {field(t("sso.issuer"), issuer, setIssuer, { placeholder: "https://idp.example.com/realms/main" })}
              {field(t("sso.clientId"), clientId, setClientId)}
              <label className="block text-sm">
                <span className="mb-1 block font-medium text-slate-700">
                  {t("sso.clientSecret", { state: cfg?.client_secret_set ? t("auditExport.isSet") : t("auditExport.notSet") })}
                </span>
                <Input type="password" value={secret} onChange={(e) => setSecret(e.target.value)} placeholder={cfg?.client_secret_set ? t("auditExport.keep") : t("auditExport.optional")} autoComplete="new-password" />
              </label>
              {field(t("sso.scopes"), scopes, setScopes)}
              {field(t("sso.claim"), claim, setClaim)}
            </div>
            <h3 className="flex items-center gap-1 pt-1 text-sm font-medium text-slate-700">
              {t("sso.mapping")}
              <InfoTip text={t("sso.mappingInfo")} size={13} />
            </h3>
            <ul className="space-y-2">
              {mappings.map((m, i) => (
                <li key={i} className="grid grid-cols-[1fr_12rem_auto] items-end gap-2">
                  <label className="block text-sm">
                    <span className="mb-1 block font-medium text-slate-700">{t("sso.mappingGroup")}</span>
                    <Input value={m.group} onChange={(e) => setMappings(mappings.map((x, j) => (j === i ? { ...x, group: e.target.value } : x)))} autoComplete="off" />
                  </label>
                  <label className="block text-sm">
                    <span className="mb-1 block font-medium text-slate-700">{t("sso.mappingRole")}</span>
                    <Select value={m.role} onChange={(e) => setMappings(mappings.map((x, j) => (j === i ? { ...x, role: e.target.value } : x)))}>
                      {(roles.some((r) => r.key === m.role) ? roles : [...roles, { key: m.role, name: m.role } as RoleInfo]).map((r) => (
                        <option key={r.key} value={r.key}>{roleLabel(r, t)}</option>
                      ))}
                    </Select>
                  </label>
                  <span className="flex gap-1 pb-0.5">
                    <Button type="button" variant="ghost" aria-label={t("sso.mappingUp")} disabled={i === 0} onClick={() => setMappings(move(mappings, i, -1))}><ArrowUp size={14} /></Button>
                    <Button type="button" variant="ghost" aria-label={t("sso.mappingDown")} disabled={i === mappings.length - 1} onClick={() => setMappings(move(mappings, i, 1))}><ArrowDown size={14} /></Button>
                    <Button type="button" variant="ghost" aria-label={t("sso.mappingRemove")} onClick={() => setMappings(mappings.filter((_, j) => j !== i))}><Trash2 size={14} /></Button>
                  </span>
                </li>
              ))}
            </ul>
            <Button type="button" variant="ghost" onClick={() => setMappings([...mappings, { group: "", role: roles.find((r) => r.key === "read_only") ? "read_only" : (roles[0]?.key ?? "read_only") }])}>
              <Plus size={14} /> {t("sso.mappingAdd")}
            </Button>
            <p className="text-xs text-slate-500">{t("sso.mappingHint")}</p>
          </fieldset>
          {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
          {conflict && <ConflictNotice conflict={conflict} onReload={async () => { setError(""); apply(await api.getOidcSettings()); }} />}
          <div className="flex gap-2">
            <Button type="submit" disabled={busy !== null || !cfg || !dirty} loading={busy === "save"}>{t("common.save")}</Button>
            <Button type="button" variant="ghost" disabled={busy !== null || !cfg || !issuer} loading={busy === "test"} onClick={test}>{t("sso.test")}</Button>
          </div>
        </form>
      </section>

      <section id="duties" className="scroll-mt-4 space-y-3 rounded-xl border border-slate-200 bg-white p-5">
        <h2 className="flex items-center gap-2 text-lg font-medium">
          {t("sso.dutiesTitle")}
          <InfoTip text={t("sso.dutiesIntro")} />
        </h2>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={operatorsDeploy} onChange={(e) => toggleDuties(e.target.checked)} />
          {t("sso.operatorsDeploy")}
        </label>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={requireComment} onChange={(e) => toggleComment(e.target.checked)} />
          {t("sso.requireComment")}
        </label>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={blueprintsOn} onChange={(e) => toggleBlueprints(e.target.checked)} />
          {t("blueprints.settings.enable")}
          <InfoTip text={t("blueprints.settings.help")} />
        </label>
        {duties.conflict && <ConflictNotice conflict={duties.conflict} onReload={async () => { applyDuties(await api.getGovernance()); }} />}
      </section>
    </>
  );
}
