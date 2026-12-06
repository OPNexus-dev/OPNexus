"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { ConflictNotice } from "@/components/ui/ConflictNotice";
import { Input, Select } from "@/components/ui/Field";
import { Loading } from "@/components/ui/Loading";
import { InfoTip } from "@/components/ui/Tooltip";
import { api, HostVariable, InterfaceOption } from "@/lib/api";
import { BlueprintRun, fieldsFromSchema, initialValues, missingRequired, ValueField, variablePayload } from "@/lib/blueprints";
import { useEditConflict } from "@/lib/editConflict";

export const fieldId = (name: string) => `bp-field-${name}`;

/**
 * Step 3: the values this firewall needs. The fields come from the variables and roles the blueprint's objects use. Every ordinary variable is
 * needed; an interface role is chosen from the interfaces the firewall really has (read live), and an optional one may be left at "not on this
 * firewall": the objects that use it are then skipped. The example of a note is shown as grey placeholder text only: nothing is ever filled in.
 * The values are saved where they always live (the variables of the host).
 */
export function BlueprintValuesForm({ run, focusName, onSaved }: { run: BlueprintRun; focusName: string | null; onSaved: () => void }) {
  const { t, errorMessage } = useLanguage();
  const [fields, setFields] = useState<ValueField[] | null>(null);
  const [existing, setExisting] = useState<HostVariable[]>([]);
  const [version, setVersion] = useState<string | undefined>(undefined);
  const [values, setValues] = useState<Record<string, string>>({});
  const [interfaces, setInterfaces] = useState<InterfaceOption[] | null>(null);
  const [interfaceError, setInterfaceError] = useState(false);
  const [tried, setTried] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const { conflict, capture, clear } = useEditConflict();
  const formRef = useRef<HTMLFormElement>(null);

  const loadInterfaces = useCallback(async () => {
    if (!run.host_id) return;
    setInterfaceError(false);
    try { setInterfaces(await api.getHostInterfaces(run.host_id)); } catch { setInterfaces([]); setInterfaceError(true); }
  }, [run.host_id]);

  const loadValues = useCallback(async (schemaFields: ValueField[]) => {
    if (!run.host_id) return;
    const loaded = await api.getHostVariables(run.host_id);
    setExisting(loaded.variables);
    setVersion(loaded.version);
    setValues(initialValues(schemaFields, loaded.variables));
  }, [run.host_id]);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        if (!run.blueprint_id) throw new Error("no blueprint");
        const schema = await api.getBlueprintSchema(run.blueprint_id);
        const list = fieldsFromSchema(schema);
        if (!active) return;
        setFields(list);
        await loadValues(list);
      } catch (e) {
        if (active) { setFields([]); setError(errorMessage(e, "blueprints.values.loadFailed")); }
      }
    })();
    void loadInterfaces();
    return () => { active = false; };
  }, [run.blueprint_id, loadValues, loadInterfaces, errorMessage]);

  // "Go to the field" from a blocker of the preview.
  useEffect(() => {
    if (focusName && fields) document.getElementById(fieldId(focusName))?.focus();
  }, [focusName, fields]);

  const missing = useMemo(() => (fields ? missingRequired(fields, values) : []), [fields, values]);
  const set = (name: string, value: string) => setValues((v) => ({ ...v, [name]: value }));

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!fields || !run.host_id) return;
    setTried(true);
    setError("");
    if (missing.length > 0) {
      document.getElementById(fieldId(missing[0]))?.focus();
      return;
    }
    setSaving(true);
    try {
      await api.setHostVariables(run.host_id, variablePayload(existing, fields, values), version);
      clear();
      onSaved();
    } catch (err) {
      if (!capture(err)) setError(errorMessage(err, "variables.saveFailed"));
    } finally {
      setSaving(false);
    }
  }

  async function reloadAfterConflict() {
    if (!fields) return;
    clear();
    await loadValues(fields);
  }

  if (fields === null) return <Loading>{t("common.loading")}</Loading>;
  const known = new Set((interfaces ?? []).map((i) => i.name));

  return (
    <form ref={formRef} onSubmit={submit} noValidate className="space-y-5" aria-label={t("blueprints.values.formLabel")}>
      <p className="text-sm text-slate-600">{t("blueprints.values.intro")}</p>
      {fields.length === 0 && !error && <p className="text-sm text-slate-500">{t("blueprints.values.none")}</p>}
      {tried && missing.length > 0 && (
        <div role="alert" className="rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-800">
          <p className="font-medium">{t("blueprints.values.missingTitle")}</p>
          <ul className="mt-1 list-disc pl-5">
            {missing.map((name) => (
              <li key={name}><a href={`#${fieldId(name)}`} onClick={(e) => { e.preventDefault(); document.getElementById(fieldId(name))?.focus(); }} className="underline">{fields.find((f) => f.name === name)?.label ?? name}</a></li>
            ))}
          </ul>
        </div>
      )}
      <div className="grid gap-4">
        {fields.map((f) => {
          const id = fieldId(f.name);
          const invalid = tried && missing.includes(f.name);
          const current = values[f.name] ?? "";
          return (
            <div key={f.name} className="space-y-1">
              <div className="flex flex-wrap items-center gap-2 text-sm font-medium text-slate-700">
                <label htmlFor={id}>{f.label}</label>
                <code className="rounded bg-slate-100 px-1 text-xs font-normal text-slate-600">{`{{${f.name}}}`}</code>
                <Badge tone={f.required ? "warning" : "neutral"}>{t(f.required ? "blueprints.values.required" : "blueprints.values.optional")}</Badge>
                {f.help && <InfoTip text={f.help} size={13} />}
              </div>
              {f.role ? (
                <Select id={id} value={current} aria-required={f.required} aria-invalid={invalid || undefined} aria-describedby={`${id}-hint`} onChange={(e) => set(f.name, e.target.value)}>
                  <option value="">{t(f.required ? "blueprints.values.chooseInterface" : "blueprints.values.notHere")}</option>
                  {current && !known.has(current) && interfaces !== null && <option value={current}>{t("blueprints.values.unknownInterface", { name: current })}</option>}
                  {(interfaces ?? []).map((i) => <option key={i.name} value={i.name}>{i.label || i.name}</option>)}
                </Select>
              ) : (
                <Input id={id} value={current} aria-required="true" aria-invalid={invalid || undefined} aria-describedby={`${id}-hint`} autoComplete="off" placeholder={f.example} onChange={(e) => set(f.name, e.target.value)} />
              )}
              <p id={`${id}-hint`} className="text-xs text-slate-500">
                {invalid ? <span className="font-medium text-red-700">{t("blueprints.values.mustFill")} </span> : null}
                {f.kind && !f.role ? `${t(`blueprints.kind.${f.kind}`)}. ` : ""}
                {f.usedBy.length > 0 ? t("blueprints.values.usedBy", { list: f.usedBy.slice(0, 4).join(", ") }) : ""}
                {f.role && !f.required ? ` ${t("blueprints.values.optionalHint")}` : ""}
              </p>
            </div>
          );
        })}
      </div>
      {fields.some((f) => f.role) && (
        <p className="text-xs text-slate-500">
          {interfaceError ? t("blueprints.values.interfacesFailed") : t("blueprints.values.interfacesNote")}{" "}
          <Link href="/network/interfaces" className="text-brand-700 underline">{t("blueprints.values.interfacesLink")}</Link>{" · "}
          <button type="button" className="text-brand-700 underline" onClick={() => void loadInterfaces()}>{t("blueprints.values.interfacesReload")}</button>
        </p>
      )}
      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
      {conflict && <ConflictNotice conflict={conflict} onReload={reloadAfterConflict} />}
      <Button type="submit" loading={saving}>{t("blueprints.values.save")}</Button>
    </form>
  );
}
