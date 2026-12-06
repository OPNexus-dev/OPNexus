"use client";

import { Plus, Rocket, Trash2 } from "lucide-react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useCallback, useEffect, useMemo, useState } from "react";
import { BlueprintSchemaEditor } from "@/components/BlueprintSchemaEditor";
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { useConfirm } from "@/components/ui/Confirm";
import { ConflictNotice } from "@/components/ui/ConflictNotice";
import { EmptyState } from "@/components/ui/EmptyState";
import { FieldGroup, Input, Label, Select } from "@/components/ui/Field";
import { Loading } from "@/components/ui/Loading";
import { PageHeader } from "@/components/ui/PageHeader";
import { useToast } from "@/components/ui/Toast";
import { api, DeviceGroup, Host, PolicyHierarchyGroup } from "@/lib/api";
import {
  annotationsToSave, Blueprint, BlueprintAnnotation, BlueprintProbe, BlueprintSchema, BlueprintWrite, emptyAnnotation, MAX_PROBES, normalizeAnnotation,
} from "@/lib/blueprints";
import { useDirty } from "@/lib/useDirty";
import { useEditConflict } from "@/lib/editConflict";
import { useCan, usePermissions } from "@/lib/usePermissions";

interface Form {
  name: string;
  description: string;
  groupIds: string[];
  hierarchyGroupId: string;
  referenceHostId: string;
  probes: { type: "ping" | "tcp"; target: string; port: string }[];
  notes: Record<string, BlueprintAnnotation>;
}

const emptyForm = (): Form => ({ name: "", description: "", groupIds: [], hierarchyGroupId: "", referenceHostId: "", probes: [], notes: {} });

function formOf(bp: Blueprint): Form {
  return {
    name: bp.name, description: bp.description, groupIds: [...bp.group_ids].sort(), hierarchyGroupId: bp.hierarchy_group_id ?? "",
    referenceHostId: bp.options?.reference_host_id ?? "",
    probes: (bp.options?.probes ?? []).map((p) => ({ type: p.type, target: p.target, port: p.port ? String(p.port) : "" })),
    notes: Object.fromEntries(Object.entries(bp.annotations ?? {}).map(([name, n]) => [name, normalizeAnnotation(n)])),
  };
}

function bodyOf(form: Form, version?: string): BlueprintWrite {
  const probes: BlueprintProbe[] = form.probes.filter((p) => p.target.trim()).map((p) => ({ type: p.type, target: p.target.trim(), port: p.type === "tcp" ? Number(p.port) || null : null }));
  return {
    name: form.name.trim(), description: form.description.trim(), group_ids: form.groupIds, hierarchy_group_id: form.hierarchyGroupId || null,
    annotations: annotationsToSave(form.notes), options: { probes, reference_host_id: form.referenceHostId || null },
    ...(version ? { expected_version: version } : {}),
  };
}

export default function BlueprintEditorPage() {
  const { t, errorMessage } = useLanguage();
  const params = useParams<{ id: string }>();
  const id = params?.id as string;
  const isNew = id === "new";
  const router = useRouter();
  const toast = useToast();
  const confirmAction = useConfirm();
  const held = usePermissions();
  const mayWrite = useCan("policy.write");
  const mayDeploy = useCan("policy.deploy");
  const mayManage = useCan("hosts.manage");
  const allowed: boolean | null = !held.loaded ? null : !held.known || held.permissions.has("policy.read");

  const [saved, setSaved] = useState<Blueprint | null>(null);
  const [form, setForm] = useState<Form>(emptyForm);
  const [schema, setSchema] = useState<BlueprintSchema | null>(null);
  const [groups, setGroups] = useState<DeviceGroup[]>([]);
  const [hierarchy, setHierarchy] = useState<PolicyHierarchyGroup[]>([]);
  const [hosts, setHosts] = useState<Host[]>([]);
  const [loadError, setLoadError] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState<"save" | "delete" | null>(null);
  const { conflict, capture, clear } = useEditConflict();
  const dirty = useDirty(form, isNew ? "new" : saved);
  const [missing, setMissing] = useState(false);

  const apply = useCallback((bp: Blueprint) => { setSaved(bp); setForm(formOf(bp)); clear(); }, [clear]);

  const loadSchema = useCallback(async () => {
    if (isNew) return;
    try { setSchema(await api.getBlueprintSchema(id)); } catch { setSchema(null); }
  }, [id, isNew]);

  useEffect(() => {
    if (!allowed) return;
    api.listGroups().then(setGroups).catch(() => setGroups([]));
    api.listPolicyHierarchyGroups().then(setHierarchy).catch(() => setHierarchy([]));
    api.listHosts().then(setHosts).catch(() => setHosts([]));
    if (isNew) return;
    api.getBlueprint(id).then(apply).catch((e) => {
      setMissing((e as { status?: number } | null)?.status === 404);
      setLoadError(errorMessage(e, "blueprints.editor.loadFailed"));
    });
    void loadSchema();
  }, [allowed, id, isNew, apply, loadSchema, errorMessage]);

  const set = <K extends keyof Form>(key: K, value: Form[K]) => setForm((f) => ({ ...f, [key]: value }));
  const toggleGroup = (gid: string) => set("groupIds", form.groupIds.includes(gid) ? form.groupIds.filter((g) => g !== gid) : [...form.groupIds, gid].sort());
  const setProbe = (index: number, patch: Partial<Form["probes"][number]>) => set("probes", form.probes.map((p, i) => (i === index ? { ...p, ...patch } : p)));

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy("save");
    setError("");
    try {
      if (isNew) {
        const created = await api.createBlueprint(bodyOf(form));
        toast.show(t("blueprints.editor.created", { name: created.name }), "success");
        router.replace(`/blueprints/${created.id}`);
        return;
      }
      const updated = await api.updateBlueprint(id, bodyOf(form, saved?.version));
      apply(updated);
      toast.show(t("blueprints.editor.saved"), "success");
      await loadSchema();
    } catch (err) {
      if (!capture(err)) setError(errorMessage(err, "common.saveFailed"));
    } finally {
      setBusy(null);
    }
  }

  async function reload() {
    setError("");
    apply(await api.getBlueprint(id));
    await loadSchema();
  }

  async function remove() {
    if (!saved) return;
    if (!(await confirmAction(t("blueprints.list.deleteConfirm", { name: saved.name }), { danger: true, confirmLabel: t("common.delete") }))) return;
    setBusy("delete");
    setError("");
    try {
      await api.deleteBlueprint(saved.id);
      toast.show(t("blueprints.list.deleted", { name: saved.name }), "success");
      router.push("/blueprints");
    } catch (err) {
      setError(errorMessage(err, "common.deleteFailed"));   // "a set-up from this blueprint is still open" and the like
      setBusy(null);
    }
  }

  const unsavedGroups = useMemo(() => !isNew && saved !== null && JSON.stringify([...saved.group_ids].sort()) !== JSON.stringify(form.groupIds), [isNew, saved, form.groupIds]);
  const title = isNew ? t("blueprints.editor.titleNew") : saved?.name ?? t("nav.items.blueprints");

  if (allowed === null) return <div><PageHeader title={title} /><Loading>{t("common.loading")}</Loading></div>;
  if (!allowed) return <div><PageHeader title={title} back={{ href: "/blueprints", label: t("blueprints.editor.back") }} /><EmptyState title={t("blueprints.forbidden")} description={t("blueprints.forbiddenHint")} /></div>;
  if (loadError) {
    return (
      <div>
        <PageHeader title={title} back={{ href: "/blueprints", label: t("blueprints.editor.back") }} />
        <p role="alert" className="text-sm text-red-600">{loadError}</p>
        {missing && <p className="mt-2 text-sm"><Link href="/blueprints" className="text-brand-700 underline">{t("blueprints.editor.back")}</Link></p>}
      </div>
    );
  }
  if (!isNew && !saved) return <div><PageHeader title={title} back={{ href: "/blueprints", label: t("blueprints.editor.back") }} /><Loading>{t("common.loading")}</Loading></div>;

  return (
    <div>
      <PageHeader
        title={title}
        info={t("blueprints.editor.info")}
        back={{ href: "/blueprints", label: t("blueprints.editor.back") }}
        actions={!isNew && (mayDeploy && mayManage
          ? <Button variant="outline" href={`/blueprints/run/new?blueprint=${id}`}><Rocket size={16} aria-hidden="true" />{t("blueprints.setup")}</Button>
          : <Button variant="outline" disabled title={t("blueprints.noRight")}><Rocket size={16} aria-hidden="true" />{t("blueprints.setup")}</Button>)}
      />
      <form onSubmit={save} className="space-y-6">
        <fieldset disabled={!mayWrite} className="space-y-6">
          <Card className="space-y-4 p-4 sm:p-5">
            <div className="grid gap-4 sm:grid-cols-2">
              <FieldGroup label={t("blueprints.editor.name")}>
                <Input required maxLength={120} value={form.name} onChange={(e) => set("name", e.target.value)} placeholder={t("blueprints.editor.namePlaceholder")} />
              </FieldGroup>
              <FieldGroup label={t("blueprints.editor.hierarchy")} hint={t("blueprints.editor.hierarchyHint")}>
                <Select value={form.hierarchyGroupId} onChange={(e) => set("hierarchyGroupId", e.target.value)}>
                  <option value="">{t("blueprints.editor.none")}</option>
                  {hierarchy.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
                </Select>
              </FieldGroup>
            </div>
            <div>
              <Label htmlFor="bp-description">{t("blueprints.editor.description")}</Label>
              <textarea
                id="bp-description"
                className="min-h-[5rem] w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-brand-500 focus:outline-none focus:ring-1 focus:ring-brand-500"
                maxLength={2000} value={form.description} onChange={(e) => set("description", e.target.value)}
              />
            </div>
            <fieldset className="space-y-2">
              <legend className="text-sm font-medium text-slate-700">{t("blueprints.editor.groups")}</legend>
              <p className="text-xs text-slate-500">{t("blueprints.editor.groupsHint")}</p>
              {groups.length === 0 && <p className="text-sm text-slate-500">{t("blueprints.editor.noGroups")}</p>}
              <ul className="grid gap-1 sm:grid-cols-2">
                {groups.map((g) => (
                  <li key={g.id}>
                    <label className="flex min-h-9 items-center gap-2 rounded-lg px-2 text-sm hover:bg-slate-50 [@media(pointer:coarse)]:min-h-11">
                      <input type="checkbox" checked={form.groupIds.includes(g.id)} onChange={() => toggleGroup(g.id)} />
                      <span className="break-words">{g.name}</span>
                    </label>
                  </li>
                ))}
              </ul>
            </fieldset>
          </Card>

          <Card className="space-y-4 p-4 sm:p-5">
            <h2 className="text-base font-semibold text-slate-900">{t("blueprints.editor.options")}</h2>
            <FieldGroup label={t("blueprints.editor.reference")} hint={t("blueprints.editor.referenceHint")}>
              <Select value={form.referenceHostId} onChange={(e) => set("referenceHostId", e.target.value)}>
                <option value="">{t("blueprints.editor.referenceAuto")}</option>
                {hosts.map((h) => <option key={h.id} value={h.id}>{h.name}</option>)}
              </Select>
            </FieldGroup>
            <div className="space-y-2">
              <h3 className="text-sm font-medium text-slate-700">{t("blueprints.editor.probes")}</h3>
              <p className="text-xs text-slate-500">{t("blueprints.editor.probesHint")}</p>
              <ul className="space-y-2">
                {form.probes.map((p, index) => (
                  <li key={index} className="grid grid-cols-1 items-end gap-2 sm:grid-cols-[8rem_1fr_7rem_auto]">
                    <label className="block text-sm">
                      <span className="mb-1 block font-medium text-slate-700">{t("blueprints.editor.probeType")}</span>
                      <Select value={p.type} onChange={(e) => setProbe(index, { type: e.target.value as "ping" | "tcp" })}>
                        <option value="ping">Ping</option>
                        <option value="tcp">TCP</option>
                      </Select>
                    </label>
                    <label className="block text-sm">
                      <span className="mb-1 block font-medium text-slate-700">{t("blueprints.editor.probeTarget")}</span>
                      <Input value={p.target} maxLength={253} onChange={(e) => setProbe(index, { target: e.target.value })} placeholder="10.0.0.53" />
                    </label>
                    <label className="block text-sm">
                      <span className="mb-1 block font-medium text-slate-700">{t("blueprints.editor.probePort")}</span>
                      <Input value={p.port} inputMode="numeric" disabled={p.type !== "tcp"} onChange={(e) => setProbe(index, { port: e.target.value.replace(/\D/g, "") })} placeholder={p.type === "tcp" ? "443" : ""} />
                    </label>
                    <Button type="button" variant="ghost" aria-label={t("blueprints.editor.probeRemove")} onClick={() => set("probes", form.probes.filter((_, i) => i !== index))}>
                      <Trash2 size={14} aria-hidden="true" />
                    </Button>
                  </li>
                ))}
              </ul>
              <Button type="button" variant="outline" disabled={form.probes.length >= MAX_PROBES} onClick={() => set("probes", [...form.probes, { type: "ping", target: "", port: "" }])}>
                <Plus size={14} aria-hidden="true" />{t("blueprints.editor.probeAdd")}
              </Button>
            </div>
          </Card>

          <Card className="space-y-3 p-4 sm:p-5">
            <h2 className="flex items-center gap-2 text-base font-semibold text-slate-900">{t("blueprints.editor.schemaTitle")}</h2>
            <p className="text-sm text-slate-600">{t("blueprints.editor.schemaIntro")}</p>
            {isNew && <p role="status" className="rounded-lg bg-slate-50 p-3 text-sm text-slate-600">{t("blueprints.editor.schemaAfterSave")}</p>}
            {unsavedGroups && <p role="status" className="rounded-lg bg-slate-50 p-3 text-sm text-slate-600">{t("blueprints.editor.schemaStale")}</p>}
            {schema && (
              <BlueprintSchemaEditor
                schema={schema}
                notes={form.notes}
                disabled={!mayWrite}
                onChange={(name, patch) => set("notes", { ...form.notes, [name]: { ...(form.notes[name] ?? emptyAnnotation()), ...patch } })}
                onRemove={(name) => set("notes", Object.fromEntries(Object.entries(form.notes).filter(([k]) => k !== name)))}
              />
            )}
          </Card>
        </fieldset>

        {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
        {conflict && <ConflictNotice conflict={conflict} onReload={reload} />}
        <div className="flex flex-wrap items-center gap-3">
          <Button type="submit" disabled={!mayWrite || (!isNew && !dirty) || !form.name.trim()} loading={busy === "save"}>{t("common.save")}</Button>
          <Button type="button" variant="ghost" href="/blueprints">{t("common.cancel")}</Button>
          {!isNew && <Button type="button" variant="dangerSubtle" className="ml-auto" disabled={!mayWrite} loading={busy === "delete"} onClick={() => void remove()}><Trash2 size={14} aria-hidden="true" />{t("common.delete")}</Button>}
        </div>
      </form>
    </div>
  );
}
