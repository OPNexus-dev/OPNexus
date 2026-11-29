"use client";

import { useDirty } from "@/lib/useDirty";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Input, Select } from "@/components/ui/Field";
import { InfoTip } from "@/components/ui/Tooltip";
import { useToast } from "@/components/ui/Toast";
import { api, Host, HostVariable, InterfaceOption } from "@/lib/api";
import { useLanguage } from "@/components/LanguageProvider";
import { useReadOnly } from "@/lib/useReadOnly";
import { Plus, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";

const ROLE_PREFIX = "IF_";

/** Site variables: values for {{NAME}} placeholders that rules, aliases and NAT entries use for this firewall.
 *  Names starting with IF_ are interface roles: their value is one of this firewall's interfaces. */
export function HostVariables({ host }: { host: Host }) {
  const { t, errorMessage } = useLanguage();
  const readOnly = useReadOnly();
  const toast = useToast();
  const [rows, setRows] = useState<HostVariable[] | null>(null);
  const [values, setValues] = useState<Record<string, string>>({});
  const [added, setAdded] = useState<string[]>([]);
  const [newName, setNewName] = useState("");
  const [newRole, setNewRole] = useState("");
  const [interfaces, setInterfaces] = useState<InterfaceOption[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [version, setVersion] = useState<string | undefined>(undefined);   // R23: the fingerprint of the values this editor was filled from
  const dirty = useDirty({ values, added }, rows);   // Save stays grey until a value or a new name differs from what was loaded or saved

  function apply(list: HostVariable[]) {
    setRows(list);
    setValues(Object.fromEntries(list.map((v) => [v.name, v.value ?? ""])));
    setAdded([]);
  }

  useEffect(() => {
    api.getHostVariables(host.id).then((r) => { apply(r.variables); setVersion(r.version); }).catch((e) => setError(errorMessage(e, "variables.loadFailed")));
  }, [host.id]);

  useEffect(() => {
    api.getHostInterfaces(host.id).then(setInterfaces).catch(() => setInterfaces([]));
  }, [host.id]);

  const allNames = [...(rows ?? []).map((r) => r.name), ...added];
  const names = allNames.filter((n) => !n.startsWith(ROLE_PREFIX));
  const roleNames = allNames.filter((n) => n.startsWith(ROLE_PREFIX));
  const usage = (name: string) => rows?.find((r) => r.name === name);

  async function save() {
    setSaving(true);
    setError(null);
    try {
      const payload = Object.fromEntries(allNames.filter((n) => (values[n] ?? "").trim() !== "").map((n) => [n, values[n].trim()]));
      const saved = await api.setHostVariables(host.id, payload, version);
      apply(saved.variables);
      setVersion(saved.version);
      toast.show(t("variables.saved"), "success");
    } catch (e) {
      setError(errorMessage(e, "variables.saveFailed"));
    } finally {
      setSaving(false);
    }
  }

  function addName() {
    const name = newName.trim().toUpperCase();
    if (!name || allNames.includes(name)) return;
    setAdded([...added, name]);
    setNewName("");
  }

  function addRole() {
    const name = ROLE_PREFIX + newRole.trim().toUpperCase().replace(/^IF_/, "");
    if (name === ROLE_PREFIX || allNames.includes(name)) return;
    setAdded([...added, name]);
    setNewRole("");
  }

  const missing = (rows ?? []).filter((r) => r.missing && !(values[r.name] ?? "").trim()).length;

  return (
    <section className="mt-8">
      <h2 className="mb-3 flex items-center gap-2 text-lg font-semibold text-slate-900">
        {t("variables.title")}
        <InfoTip text={t("variables.intro")} />
        {missing > 0 && <Badge tone="warning">{t("variables.missing", { n: missing })}</Badge>}
      </h2>
      <Card className="p-5">
        {error && <p role="alert" className="mb-3 text-sm text-red-600">{error}</p>}
        {rows && names.length === 0 && <p className="text-sm text-slate-500">{t("variables.empty")}</p>}
        <fieldset disabled={readOnly} className="space-y-3">
          {names.map((name) => {
            const info = usage(name);
            return (
              <div key={name} className="grid items-center gap-2 sm:grid-cols-[14rem_1fr_auto]">
                <code className="font-mono text-sm text-slate-800">{`{{${name}}}`}</code>
                <div>
                  <Input value={values[name] ?? ""} onChange={(e) => setValues({ ...values, [name]: e.target.value })} placeholder={info?.missing ? t("variables.required") : ""} aria-label={name} />
                  {info && info.used_by.length > 0 && <p className="mt-1 text-xs text-slate-500">{t("variables.usedBy", { list: info.used_by.map((u) => u.label).slice(0, 4).join(", ") })}</p>}
                </div>
                <Button type="button" variant="ghost" onClick={() => { setValues({ ...values, [name]: "" }); setAdded(added.filter((n) => n !== name)); }} aria-label={t("rules.delete")} title={t("rules.delete")}>
                  <Trash2 size={14} />
                </Button>
              </div>
            );
          })}
          <div className="flex flex-wrap items-center gap-2 pt-2">
            <Input className="max-w-[14rem]" value={newName} onChange={(e) => setNewName(e.target.value.toUpperCase())} placeholder="LAN_NET" onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); addName(); } }} aria-label={t("variables.newName")} />
            <Button type="button" variant="outline" onClick={addName}><Plus size={14} />{t("variables.add")}</Button>
            <Button type="button" onClick={save} disabled={saving || !dirty} loading={saving}>{t("common.save")}</Button>
          </div>
        </fieldset>
      </Card>

      <h2 className="mb-3 mt-8 flex items-center gap-2 text-lg font-semibold text-slate-900">
        {t("roles.title")}
        <InfoTip text={t("roles.intro")} />
      </h2>
      <Card className="p-5">
        {rows && roleNames.length === 0 && <p className="text-sm text-slate-500">{t("roles.empty")}</p>}
        <fieldset disabled={readOnly} className="space-y-3">
          {roleNames.map((name) => {
            const info = usage(name);
            return (
              <div key={name} className="grid items-center gap-2 sm:grid-cols-[14rem_1fr_auto]">
                <code className="font-mono text-sm text-slate-800">{`{{${name}}}`}</code>
                <div>
                  <Select value={values[name] ?? ""} onChange={(e) => setValues({ ...values, [name]: e.target.value })} aria-label={name}>
                    <option value="">{t("roles.none")}</option>
                    {values[name] && !interfaces.some((o) => o.name === values[name]) && <option value={values[name]}>{values[name]}</option>}
                    {interfaces.map((o) => (
                      <option key={o.name} value={o.name}>{o.label} ({o.name})</option>
                    ))}
                  </Select>
                  {info && info.used_by.length > 0 && <p className="mt-1 text-xs text-slate-500">{t("roles.usedBy", { list: info.used_by.map((u) => u.label).slice(0, 4).join(", ") })}</p>}
                </div>
                <Button type="button" variant="ghost" onClick={() => { setValues({ ...values, [name]: "" }); setAdded(added.filter((n) => n !== name)); }} aria-label={t("rules.delete")} title={t("rules.delete")}>
                  <Trash2 size={14} />
                </Button>
              </div>
            );
          })}
          <div className="flex flex-wrap items-center gap-2 pt-2">
            <Input className="max-w-[14rem]" value={newRole} onChange={(e) => setNewRole(e.target.value.toUpperCase())} placeholder="GUEST" onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); addRole(); } }} aria-label={t("roles.newName")} />
            <Button type="button" variant="outline" onClick={addRole}><Plus size={14} />{t("roles.add")}</Button>
            <Button type="button" onClick={save} disabled={saving || !dirty} loading={saving}>{t("common.save")}</Button>
          </div>
        </fieldset>
      </Card>
    </section>
  );
}
