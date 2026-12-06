"use client";

import { Trash2 } from "lucide-react";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Input, Select } from "@/components/ui/Field";
import { ANNOTATION_KINDS, BlueprintAnnotation, BlueprintSchema, emptyAnnotation } from "@/lib/blueprints";

const KIND_LABEL_KEYS: Record<string, string> = {
  rule: "blueprints.kinds.rule", policy_hierarchy_rule: "blueprints.kinds.policy_hierarchy_rule", alias: "blueprints.kinds.alias",
  port_forward: "blueprints.kinds.port_forward", one_to_one: "blueprints.kinds.one_to_one", outbound_nat: "blueprints.kinds.outbound_nat",
  ipsec_tunnel: "blueprints.kinds.ipsec_tunnel", openvpn_instance: "blueprints.kinds.openvpn_instance", wireguard_tunnel: "blueprints.kinds.wireguard_tunnel",
};

/** How many objects of each kind the blueprint reaches, as one line ("12 rules, 3 aliases"). */
export function ObjectCounts({ schema }: { schema: BlueprintSchema }) {
  const { t } = useLanguage();
  const parts = Object.entries(schema.objects).filter(([kind, n]) => kind !== "total" && n > 0 && KIND_LABEL_KEYS[kind]).map(([kind, n]) => `${n} ${t(KIND_LABEL_KEYS[kind])}`);
  return <p className="text-sm text-slate-600">{parts.length ? t("blueprints.editor.objectsLine", { list: parts.join(", ") }) : t("blueprints.editor.noObjects")}</p>;
}

/**
 * The variables and interface roles the blueprint's objects use (derived from the objects, never stored) with the notes of the blueprint author.
 * A note changes how a name is asked for in the wizard; the example only ever appears as grey placeholder text there, never as a value.
 */
export function BlueprintSchemaEditor({ schema, notes, disabled, onChange, onRemove }: {
  schema: BlueprintSchema;
  notes: Record<string, BlueprintAnnotation>;
  disabled?: boolean;
  onChange: (name: string, patch: Partial<BlueprintAnnotation>) => void;
  onRemove: (name: string) => void;
}) {
  const { t } = useLanguage();
  const note = (name: string) => notes[name] ?? emptyAnnotation();
  const unused = Object.keys(notes).filter((name) => !schema.variables.some((v) => v.name === name));

  return (
    <div className="space-y-4">
      <ObjectCounts schema={schema} />
      {schema.variables.length === 0 && <p className="text-sm text-slate-500">{t("blueprints.editor.noVariables")}</p>}
      <ul className="space-y-3">
        {schema.variables.map((v) => {
          const n = note(v.name);
          const id = `bp-note-${v.name}`;
          return (
            <li key={v.name} className="space-y-3 rounded-xl border border-slate-200 p-3 sm:p-4" aria-labelledby={`${id}-title`}>
              <div className="flex flex-wrap items-center gap-2">
                <code id={`${id}-title`} className="font-mono text-sm font-semibold text-slate-900">{`{{${v.name}}}`}</code>
                <Badge tone={v.role ? "info" : "neutral"}>{t(v.role ? "blueprints.editor.role" : "blueprints.editor.variable")}</Badge>
                <span className="text-xs text-slate-500">{t("blueprints.editor.usedBy", { n: v.used_by.length, list: [...new Set(v.used_by.map((u) => u.label))].slice(0, 4).join(", ") })}</span>
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <label className="block text-sm">
                  <span className="mb-1 block font-medium text-slate-700">{t("blueprints.editor.label")}</span>
                  <Input value={n.label} maxLength={80} disabled={disabled} placeholder={v.name} onChange={(e) => onChange(v.name, { label: e.target.value })} />
                </label>
                {!v.role && (
                  <label className="block text-sm">
                    <span className="mb-1 block font-medium text-slate-700">{t("blueprints.editor.kind")}</span>
                    <Select value={n.kind ?? ""} disabled={disabled} onChange={(e) => onChange(v.name, { kind: (e.target.value || null) as BlueprintAnnotation["kind"] })}>
                      <option value="">{t("blueprints.editor.kindAny")}</option>
                      {ANNOTATION_KINDS.map((k) => <option key={k} value={k}>{t(`blueprints.kind.${k}`)}</option>)}
                    </Select>
                  </label>
                )}
                <label className="block text-sm sm:col-span-2">
                  <span className="mb-1 block font-medium text-slate-700">{t("blueprints.editor.help")}</span>
                  <Input value={n.help} maxLength={300} disabled={disabled} onChange={(e) => onChange(v.name, { help: e.target.value })} />
                </label>
                {!v.role && (
                  <label className="block text-sm sm:col-span-2">
                    <span className="mb-1 block font-medium text-slate-700">{t("blueprints.editor.example")}</span>
                    <Input value={n.example} maxLength={80} disabled={disabled} placeholder="10.20.0.0/24" onChange={(e) => onChange(v.name, { example: e.target.value })} />
                    <span className="mt-1 block text-xs text-slate-500">{t("blueprints.editor.exampleHint")}</span>
                  </label>
                )}
                {v.role && (
                  <label className="flex items-start gap-2 text-sm sm:col-span-2">
                    <input type="checkbox" className="mt-1" checked={n.required} disabled={disabled} onChange={(e) => onChange(v.name, { required: e.target.checked })} />
                    <span>{t("blueprints.editor.roleRequired")}<span className="block text-xs text-slate-500">{t("blueprints.editor.roleRequiredHint")}</span></span>
                  </label>
                )}
              </div>
            </li>
          );
        })}
      </ul>
      {unused.length > 0 && (
        <div className="space-y-2">
          <h3 className="text-sm font-semibold text-slate-800">{t("blueprints.editor.unusedTitle")}</h3>
          <ul className="space-y-2">
            {unused.map((name) => (
              <li key={name} className="flex flex-wrap items-center gap-2 rounded-lg bg-slate-50 px-3 py-2 text-sm">
                <code className="font-mono">{`{{${name}}}`}</code>
                <Badge tone="warning">{t("blueprints.editor.unused")}</Badge>
                <Button type="button" variant="ghost" className="ml-auto" disabled={disabled} onClick={() => onRemove(name)} aria-label={t("blueprints.editor.removeNote", { name })}>
                  <Trash2 size={14} aria-hidden="true" />{t("blueprints.editor.removeNoteShort")}
                </Button>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
