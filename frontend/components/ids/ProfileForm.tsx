"use client";

import { formatDateTime } from "@/lib/format";
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { FieldGroup, Input, Select } from "@/components/ui/Field";
import { InfoTip } from "@/components/ui/Tooltip";
import { DownloadPlanCard, TokenCard } from "@/components/ids/DownloadPlan";
import { WavesEditor } from "@/components/ids/WavesEditor";
import { DeviceGroup, Host, IdsOverrideItem, IdsPolicyItem, IdsProfile, IdsProfileCreate, IdsProbe, IdsRevision, IdsUserRuleItem } from "@/lib/api";
import { IdsSection, NEW_ACTIONS, OVERRIDE_ACTIONS, POLICY_ACTIONS, USER_ACTIONS, lines, newOverride, newPolicy, newUserRule } from "@/lib/ids";
import { ReactNode, useEffect, useState } from "react";

type Change = (patch: Partial<IdsProfileCreate>) => void;

function Check({ label, checked, onChange, disabled, hint }: { label: string; checked: boolean; onChange: (v: boolean) => void; disabled?: boolean; hint?: string }) {
  return (
    <label className="flex items-center gap-2 text-sm text-slate-700">
      <input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      <span>{label}</span>{hint && <InfoTip text={hint} size={13} />}
    </label>
  );
}

/** One entry per line. The form gets the entries while the person types (so "Save draft" enables at once, not only after the box loses focus); the text itself stays
 * what was typed (a trailing newline, a half-typed line) until the value changes from outside (restore, reload). */
function Lines({ label, hint, value, onChange, disabled, rows = 3 }: { label: string; hint?: string; value: string[]; onChange: (v: string[]) => void; disabled?: boolean; rows?: number }) {
  const [text, setText] = useState(value.join("\n"));
  useEffect(() => {
    setText((current) => (lines(current).join("\n") === value.join("\n") ? current : value.join("\n")));
  }, [value]);
  return (
    <FieldGroup label={label} hint={hint}>
      <textarea className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-sm" rows={rows} aria-label={label} disabled={disabled} value={text}
        onChange={(e) => { setText(e.target.value); onChange(lines(e.target.value)); }} />
    </FieldGroup>
  );
}

function Card({ title, children }: { title: string; children: ReactNode }) {
  return <section className="rounded-xl border border-slate-200 p-4"><h2 className="mb-3 font-medium text-slate-900">{title}</h2><div className="space-y-3">{children}</div></section>;
}

function ActionSelect({ value, options, onChange, disabled, label }: { value: string; options: readonly string[]; onChange: (v: string) => void; disabled?: boolean; label: string }) {
  const { t } = useLanguage();
  return <Select aria-label={label} value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)}>{options.map((o) => <option key={o} value={o}>{t(`ids.action.${o}`)}</option>)}</Select>;
}

function General({ value, onChange, disabled }: { value: IdsProfileCreate; onChange: Change; disabled: boolean }) {
  const { t } = useLanguage();
  const logging = value.logging;
  const setLogging = (patch: Partial<IdsProfileCreate["logging"]>) => onChange({ logging: { ...logging, ...patch } });
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card title={t("ids.editor.basics")}>
        <FieldGroup label={t("ids.field.name")}><Input value={value.name} disabled={disabled} maxLength={120} onChange={(e) => onChange({ name: e.target.value })} /></FieldGroup>
        <FieldGroup label={t("ids.field.description")}><Input value={value.description} disabled={disabled} onChange={(e) => onChange({ description: e.target.value })} /></FieldGroup>
        <Check label={t("ids.field.enabled")} checked={value.enabled} disabled={disabled} onChange={(enabled) => onChange({ enabled })} hint={t("ids.hint.enabled")} />
        <FieldGroup label={t("ids.field.mode")} hint={t("ids.hint.mode")}>
          <Select value={value.mode} disabled={disabled} onChange={(e) => onChange({ mode: e.target.value as "ids" | "ips" })}>
            <option value="ids">{t("ids.mode.ids")}</option><option value="ips">{t("ids.mode.ips")}</option>
          </Select>
        </FieldGroup>
        {value.mode === "ips" && (
          <FieldGroup label={t("ids.field.ips_engine")} hint={t("ids.hint.engine")}>
            <Select value={value.ips_engine} disabled={disabled} onChange={(e) => onChange({ ips_engine: e.target.value as "netmap" | "divert" })}>
              <option value="netmap">{t("ids.engine.netmap")}</option><option value="divert">{t("ids.engine.divert")}</option>
            </Select>
          </FieldGroup>
        )}
      </Card>
      <Card title={t("ids.editor.network")}>
        <Lines label={t("ids.field.interfaces")} hint={t("ids.hint.interfaces")} value={value.interfaces} disabled={disabled} onChange={(interfaces) => onChange({ interfaces })} />
        <Lines label={t("ids.field.homenet")} hint={t("ids.hint.homenet")} value={value.homenet} disabled={disabled} onChange={(homenet) => onChange({ homenet })} />
        <Check label={t("ids.field.promisc")} checked={value.promisc} disabled={disabled} onChange={(promisc) => onChange({ promisc })} />
      </Card>
      <Card title={t("ids.editor.logging")}>
        <Check label={t("ids.field.syslog")} checked={!!logging.syslog} disabled={disabled} onChange={(syslog) => setLogging({ syslog })} />
        <Check label={t("ids.field.syslog_eve")} checked={!!logging.syslog_eve} disabled={disabled} onChange={(syslog_eve) => setLogging({ syslog_eve })} />
        <Check label={t("ids.field.log_payload")} checked={!!logging.log_payload} disabled={disabled} onChange={(log_payload) => setLogging({ log_payload })} hint={t("ids.hint.logPayload")} />
      </Card>
    </div>
  );
}

function RuleSets({ value, onChange, disabled, profile, onProfile }: { value: IdsProfileCreate; onChange: Change; disabled: boolean; profile: IdsProfile | null; onProfile: (p: IdsProfile) => void }) {
  const { t } = useLanguage();
  // The rule sets, the update time of them (download plan) and the token of the sources: three cards.
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card title={t("ids.editor.rulesets")}>
        <Lines label={t("ids.field.rulesets")} hint={t("ids.hint.rulesets")} value={value.rulesets} disabled={disabled} rows={6} onChange={(rulesets) => onChange({ rulesets })} />
        <p className="flex items-center gap-1.5 text-xs text-slate-500">{t("ids.editor.rulesetsShort")}<InfoTip text={t("ids.editor.rulesetsInfo")} size={13} /></p>
      </Card>
      <DownloadPlanCard value={value} onChange={onChange} disabled={disabled} profile={profile} firstHostId={profile?.effective_host_ids?.[0] ?? value.target_host_ids[0] ?? null} />
      <TokenCard profile={profile} onProfile={onProfile} />
    </div>
  );
}

function Policies({ value, onChange, disabled }: { value: IdsProfileCreate; onChange: Change; disabled: boolean }) {
  const { t } = useLanguage();
  const set = (index: number, patch: Partial<IdsPolicyItem>) => onChange({ policies: value.policies.map((p, i) => (i === index ? { ...p, ...patch } : p)) });
  return (
    <Card title={t("ids.editor.policies")}>
      {value.policies.length === 0 && <p className="text-sm text-slate-500">{t("ids.editor.noPolicies")}</p>}
      {value.policies.map((p, index) => (
        <div key={p.key} className="space-y-2 rounded-lg border border-slate-200 p-3" data-testid={`ids-policy-${p.key}`}>
          <div className="grid gap-2 sm:grid-cols-2">
            <FieldGroup label={t("ids.field.policyDescription")}><Input value={p.description} disabled={disabled} onChange={(e) => set(index, { description: e.target.value })} /></FieldGroup>
            <FieldGroup label={t("ids.field.prio")}><Input type="number" min={0} max={9999} value={p.prio} disabled={disabled} onChange={(e) => set(index, { prio: Number(e.target.value) })} /></FieldGroup>
          </div>
          <div className="grid gap-2 sm:grid-cols-2">
            <FieldGroup label={t("ids.field.matchAction")} hint={t("ids.hint.matchAction")}>
              <div className="flex flex-wrap gap-3">{POLICY_ACTIONS.map((a) => (
                <Check key={a} label={t(`ids.action.${a}`)} checked={p.action.includes(a)} disabled={disabled}
                  onChange={(on) => set(index, { action: on ? [...p.action, a] : p.action.filter((x) => x !== a) })} />
              ))}</div>
            </FieldGroup>
            <FieldGroup label={t("ids.field.newAction")} hint={t("ids.hint.newAction")}>
              <ActionSelect label={t("ids.field.newAction")} value={p.new_action} options={NEW_ACTIONS} disabled={disabled} onChange={(new_action) => set(index, { new_action })} />
            </FieldGroup>
          </div>
          <Lines label={t("ids.field.policyRulesets")} value={p.rulesets} disabled={disabled} onChange={(rulesets) => set(index, { rulesets })} />
          <Lines label={t("ids.field.content")} hint={t("ids.hint.content")} value={p.content} disabled={disabled} onChange={(content) => set(index, { content })} />
          <div className="flex items-center justify-between">
            <Check label={t("ids.field.enabled")} checked={p.enabled} disabled={disabled} onChange={(enabled) => set(index, { enabled })} />
            <Button variant="dangerSubtle" disabled={disabled} onClick={() => onChange({ policies: value.policies.filter((_, i) => i !== index) })}>{t("ids.editor.remove")}</Button>
          </div>
        </div>
      ))}
      <Button variant="outline" disabled={disabled} onClick={() => onChange({ policies: [...value.policies, newPolicy(value.policies, value.rulesets)] })}>{t("ids.editor.addPolicy")}</Button>
    </Card>
  );
}

function UserRules({ value, onChange, disabled }: { value: IdsProfileCreate; onChange: Change; disabled: boolean }) {
  const { t } = useLanguage();
  const setRule = (index: number, patch: Partial<IdsUserRuleItem>) => onChange({ user_rules: value.user_rules.map((r, i) => (i === index ? { ...r, ...patch } : r)) });
  const setOverride = (index: number, patch: Partial<IdsOverrideItem>) => onChange({ overrides: value.overrides.map((o, i) => (i === index ? { ...o, ...patch } : o)) });
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card title={t("ids.editor.userRules")}>
        {value.user_rules.length === 0 && <p className="text-sm text-slate-500">{t("ids.editor.noUserRules")}</p>}
        {value.user_rules.map((r, index) => (
          <div key={r.key} className="space-y-2 rounded-lg border border-slate-200 p-3" data-testid={`ids-rule-${r.key}`}>
            <FieldGroup label={t("ids.field.policyDescription")}><Input value={r.description} disabled={disabled} onChange={(e) => setRule(index, { description: e.target.value })} /></FieldGroup>
            <div className="grid gap-2 sm:grid-cols-2">
              <FieldGroup label={t("ids.field.source")}><Input value={r.source} disabled={disabled} onChange={(e) => setRule(index, { source: e.target.value })} /></FieldGroup>
              <FieldGroup label={t("ids.field.destination")}><Input value={r.destination} disabled={disabled} onChange={(e) => setRule(index, { destination: e.target.value })} /></FieldGroup>
            </div>
            <div className="grid gap-2 sm:grid-cols-2">
              <FieldGroup label={t("ids.field.userAction")}><ActionSelect label={t("ids.field.userAction")} value={r.action} options={USER_ACTIONS} disabled={disabled} onChange={(action) => setRule(index, { action })} /></FieldGroup>
              <FieldGroup label={t("ids.field.fingerprint")} hint={t("ids.hint.fingerprint")}><Input value={r.fingerprint} disabled={disabled} onChange={(e) => setRule(index, { fingerprint: e.target.value })} /></FieldGroup>
            </div>
            <div className="flex items-center justify-between">
              <div className="flex flex-wrap gap-4">
                <Check label={t("ids.field.enabled")} checked={r.enabled} disabled={disabled} onChange={(enabled) => setRule(index, { enabled })} />
                <Check label={t("ids.field.bypass")} checked={r.bypass} disabled={disabled} onChange={(bypass) => setRule(index, { bypass })} hint={t("ids.hint.bypass")} />
              </div>
              <Button variant="dangerSubtle" disabled={disabled} onClick={() => onChange({ user_rules: value.user_rules.filter((_, i) => i !== index) })}>{t("ids.editor.remove")}</Button>
            </div>
          </div>
        ))}
        <Button variant="outline" disabled={disabled} onClick={() => onChange({ user_rules: [...value.user_rules, newUserRule(value.user_rules)] })}>{t("ids.editor.addUserRule")}</Button>
      </Card>
      <Card title={t("ids.editor.overrides")}>
        {value.overrides.length === 0 && <p className="text-sm text-slate-500">{t("ids.editor.noOverrides")}</p>}
        {value.overrides.map((o, index) => (
          <div key={index} className="flex flex-wrap items-end gap-2" data-testid={`ids-override-${index}`}>
            <FieldGroup label={t("ids.field.sid")}><Input type="number" min={1} value={o.sid} disabled={disabled} onChange={(e) => setOverride(index, { sid: Number(e.target.value) })} /></FieldGroup>
            <FieldGroup label={t("ids.field.overrideAction")}><ActionSelect label={t("ids.field.overrideAction")} value={o.action} options={OVERRIDE_ACTIONS} disabled={disabled} onChange={(action) => setOverride(index, { action })} /></FieldGroup>
            <Button variant="dangerSubtle" disabled={disabled} onClick={() => onChange({ overrides: value.overrides.filter((_, i) => i !== index) })}>{t("ids.editor.remove")}</Button>
          </div>
        ))}
        <Button variant="outline" disabled={disabled} onClick={() => onChange({ overrides: [...value.overrides, newOverride(value.overrides)] })}>{t("ids.editor.addOverride")}</Button>
      </Card>
    </div>
  );
}

function Targets({ value, onChange, disabled, hosts, groups }: { value: IdsProfileCreate; onChange: Change; disabled: boolean; hosts: Host[]; groups: DeviceGroup[] }) {
  const { t } = useLanguage();
  const toggle = (list: string[], id: string) => (list.includes(id) ? list.filter((x) => x !== id) : [...list, id]);
  const setProbe = (index: number, patch: Partial<IdsProbe>) => onChange({ probes: value.probes.map((p, i) => (i === index ? { ...p, ...patch } : p)) });
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card title={t("ids.editor.targetsAndWaves")}>
        <p className="text-xs text-slate-500">{t("ids.editor.oneProfilePerFirewall")}</p>
        <fieldset className="space-y-1"><legend className="mb-1 text-sm font-medium text-slate-700">{t("ids.editor.hosts")}</legend>
          {hosts.map((h) => <Check key={h.id} label={h.name} checked={value.target_host_ids.includes(h.id)} disabled={disabled} onChange={() => onChange({ target_host_ids: toggle(value.target_host_ids, h.id) })} />)}
        </fieldset>
        {groups.length > 0 && <fieldset className="space-y-1"><legend className="mb-1 text-sm font-medium text-slate-700">{t("ids.editor.groups")}</legend>
          {groups.map((g) => <Check key={g.id} label={g.name} checked={value.target_group_ids.includes(g.id)} disabled={disabled} onChange={() => onChange({ target_group_ids: toggle(value.target_group_ids, g.id) })} />)}
        </fieldset>}
        <hr className="border-slate-200" />
        <WavesEditor value={value} onChange={(waves) => onChange({ waves })} disabled={disabled} hosts={hosts} groups={groups} />
      </Card>
      <Card title={t("ids.editor.watching")}>
        <FieldGroup label={t("ids.field.observeSeconds")} hint={t("ids.hint.observe")}>
          <Input type="number" min={60} max={900} value={value.observe_seconds} disabled={disabled} onChange={(e) => onChange({ observe_seconds: Number(e.target.value) })} />
        </FieldGroup>
        {value.probes.map((p, index) => (
          <div key={index} className="flex flex-wrap items-end gap-2" data-testid={`ids-probe-${index}`}>
            <FieldGroup label={t("ids.field.probeType")}>
              <Select value={p.type} disabled={disabled} onChange={(e) => setProbe(index, e.target.value === "tcp" ? { type: "tcp" } : { type: "ping", port: null })}><option value="ping">ping</option><option value="tcp">tcp</option></Select>
            </FieldGroup>
            <FieldGroup label={t("ids.field.probeTarget")}><Input value={p.target} disabled={disabled} onChange={(e) => setProbe(index, { target: e.target.value })} /></FieldGroup>
            {p.type === "tcp" && <FieldGroup label={t("ids.field.probePort")}><Input type="number" min={1} max={65535} value={p.port ?? ""} disabled={disabled} onChange={(e) => setProbe(index, { port: e.target.value ? Number(e.target.value) : null })} /></FieldGroup>}
            <Button variant="dangerSubtle" disabled={disabled} onClick={() => onChange({ probes: value.probes.filter((_, i) => i !== index) })}>{t("ids.editor.remove")}</Button>
          </div>
        ))}
        <Button variant="outline" disabled={disabled || value.probes.length >= 10} onClick={() => onChange({ probes: [...value.probes, { type: "ping", target: "", port: null }] })}>{t("ids.editor.addProbe")}</Button>
      </Card>
    </div>
  );
}

function History({ revisions, onRestore, disabled }: { revisions: IdsRevision[]; onRestore: (snapshot: Partial<IdsProfileCreate>) => void; disabled: boolean }) {
  const { t, ts, locale } = useLanguage();
  return (
    <Card title={t("ids.editor.history")}>
      {revisions.length === 0 && <p className="text-sm text-slate-500">{t("review.rule.noHistory")}</p>}
      {revisions.map((r, i) => (
        <div key={r.id} className="rounded-lg border border-slate-200 p-3 text-sm">
          <div className="flex justify-between gap-2"><strong>{t("review.version", { n: revisions.length - i })}</strong><span className="text-slate-500">{formatDateTime(r.created_at, locale)}</span></div>
          <p className="my-1 text-slate-500">{ts(r.note)}</p>
          <Button variant="ghost" disabled={disabled} onClick={() => onRestore(r.snapshot)}>{t("ids.editor.restore")}</Button>
        </div>
      ))}
    </Card>
  );
}

/** One section (tab) of the profile editor. The form is controlled by the page; saving is the page's job. */
export function ProfileForm({ section, value, onChange, disabled, hosts, groups, revisions, onRestore, profile = null, onProfile = () => {} }: {
  section: IdsSection; value: IdsProfileCreate; onChange: Change; disabled: boolean; hosts: Host[]; groups: DeviceGroup[]; revisions: IdsRevision[]; onRestore: (s: Partial<IdsProfileCreate>) => void;
  /** the stored profile (null while it is new): the download plan and the token belong to it */
  profile?: IdsProfile | null; onProfile?: (p: IdsProfile) => void;
}) {
  if (section === "general") return <General value={value} onChange={onChange} disabled={disabled} />;
  if (section === "rulesets") return <RuleSets value={value} onChange={onChange} disabled={disabled} profile={profile} onProfile={onProfile} />;
  if (section === "policies") return <Policies value={value} onChange={onChange} disabled={disabled} />;
  if (section === "rules") return <UserRules value={value} onChange={onChange} disabled={disabled} />;
  if (section === "targets") return <Targets value={value} onChange={onChange} disabled={disabled} hosts={hosts} groups={groups} />;
  return <History revisions={revisions} onRestore={onRestore} disabled={disabled} />;
}
