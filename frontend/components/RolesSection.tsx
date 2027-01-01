"use client";

import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { ConflictNotice } from "@/components/ui/ConflictNotice";
import { useConfirm } from "@/components/ui/Confirm";
import { DataTable } from "@/components/ui/DataTable";
import { FieldGroup, Input } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { useToast } from "@/components/ui/Toast";
import { InfoTip } from "@/components/ui/Tooltip";
import { useLanguage } from "@/components/LanguageProvider";
import { api, PermissionInfo, RoleInfo } from "@/lib/api";
import { useEditConflict } from "@/lib/editConflict";
import { roleLabel } from "@/lib/roles";
import { useCan, usePermissions } from "@/lib/usePermissions";
import { Copy, Eye, Pencil, Plus, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";

const TIERS = ["read", "prepare", "deploy", "admin"] as const;

/** The roles there are and the permissions each one holds (R29). `headless`: the page around it already carries the heading. */
export function RolesSection({ headless = false }: { headless?: boolean }) {
  const { t, errorMessage } = useLanguage();
  const toast = useToast();
  const confirmAction = useConfirm();
  const canManage = useCan("roles.manage");
  const [roles, setRoles] = useState<RoleInfo[] | null>(null);
  const [catalogue, setCatalogue] = useState<PermissionInfo[]>([]);
  const [error, setError] = useState("");
  const [hidden, setHidden] = useState(false);
  const [editing, setEditing] = useState<{ role: RoleInfo | null; seed?: RoleInfo } | null>(null);

  async function load() {
    try {
      const [list, perms] = await Promise.all([api.listRoles(), api.listPermissions()]);
      setRoles(list);
      setCatalogue(perms);
      setError("");
    } catch (e) {
      setHidden(true);   // an account that may not even read the roles (a custom role without the right) sees no section
      setError(errorMessage(e));
    }
  }
  useEffect(() => { load(); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  async function remove(role: RoleInfo) {
    // Ask the server how many accounts use the role NOW (the table may be old): the question must not say "nobody" while somebody does (U3b B3).
    let fresh = role;
    try { fresh = (await api.listRoles()).find((r) => r.key === role.key) ?? role; } catch { /* the server still refuses a role in use */ }
    const inUse = fresh.accounts + fresh.sso_groups > 0;
    const body = inUse
      ? t("accessRoles.deleteInUse", { accounts: fresh.accounts, sso_groups: fresh.sso_groups })
      : t("accessRoles.deleteBody");
    if (!(await confirmAction(t("accessRoles.deleteTitle", { name: role.name }) + " " + body, { danger: true, blocked: inUse }))) return;
    try {
      await api.deleteRole(role.key);
      toast.show(t("accessRoles.deleted"), "success");
      await load();
    } catch (e) {
      setError(errorMessage(e, "common.deleteFailed"));
    }
  }

  if (hidden) return null;

  return (
    <section id="roles" className="scroll-mt-4 space-y-4 rounded-xl border border-slate-200 bg-white p-5">
      <div className={`flex items-center gap-2 ${headless ? "justify-end" : "justify-between"}`}>
        {!headless && <h2 className="flex items-center gap-2 text-lg font-medium">{t("accessRoles.title")}<InfoTip text={t("accessRoles.intro")} /></h2>}
        {canManage && (
          <Button type="button" onClick={() => setEditing({ role: null })}><Plus size={16} />{t("accessRoles.new")}</Button>
        )}
      </div>
      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
      {roles && (
        <DataTable
          label={t("accessRoles.title")}
          rows={roles}
          rowKey={(r) => r.key}
          columns={[
            {
              key: "name", header: t("accessRoles.colName"), priority: "primary", isTitle: true,
              cell: (r) => (
                <span className="inline-flex flex-wrap items-center gap-1.5">
                  {roleLabel(r, t)}
                  {r.builtin && <Badge tone="neutral">{t("accessRoles.builtin")}</Badge>}
                  {r.description && <span className="text-xs font-normal text-slate-500">{r.description}</span>}
                </span>
              ),
            },
            { key: "perms", header: t("accessRoles.colPermissions"), priority: "high", cell: (r) => t("accessRoles.permissionCount", { count: r.permissions.length, total: catalogue.length || r.permissions.length }) },
            { key: "accounts", header: t("accessRoles.colAccounts"), priority: "medium", cell: (r) => r.accounts },
            { key: "sso", header: t("accessRoles.colSso"), priority: "low", cell: (r) => r.sso_groups },
          ]}
          actions={(r) => [
            { key: "view", label: r.builtin || !canManage ? t("accessRoles.view") : t("accessRoles.edit"), icon: r.builtin || !canManage ? Eye : Pencil, onSelect: () => setEditing({ role: r }) },
            ...(canManage ? [{ key: "copy", label: t("accessRoles.copy"), icon: Copy, onSelect: () => setEditing({ role: null, seed: r }) }] : []),
            ...(canManage && !r.builtin ? [{ key: "delete", label: t("accessRoles.delete"), icon: Trash2, tone: "danger" as const, onSelect: () => remove(r) }] : []),
          ]}
        />
      )}
      {editing && (
        <RoleEditor
          role={editing.role}
          seed={editing.seed}
          catalogue={catalogue}
          canManage={canManage}
          onClose={() => setEditing(null)}
          onReloaded={() => load()}
          onSaved={async (created) => {
            setEditing(null);
            toast.show(t(created ? "accessRoles.created" : "accessRoles.saved"), "success");
            await load();
          }}
        />
      )}
    </section>
  );
}

function RoleEditor({ role, seed, catalogue, canManage, onClose, onSaved, onReloaded }: {
  role: RoleInfo | null; seed?: RoleInfo; catalogue: PermissionInfo[]; canManage: boolean; onClose: () => void; onSaved: (created: boolean) => void; onReloaded?: () => void;
}) {
  const { t, errorMessage } = useLanguage();
  const held = usePermissions();
  const source = role ?? seed ?? null;
  const locked = (role?.builtin ?? false) || !canManage;
  const [name, setName] = useState(role ? role.name : seed ? `${roleLabel(seed, t)} (2)` : "");
  const [description, setDescription] = useState(source?.description ?? "");
  const [chosen, setChosen] = useState<Set<string>>(new Set(source?.permissions ?? []));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [version, setVersion] = useState(role?.version);     // R23: the fingerprint of the role this editor was filled from
  const { conflict, capture, clear } = useEditConflict();

  const areas = Array.from(new Set(catalogue.map((p) => p.area)));
  // Nobody hands out what they do not hold themselves; what the role already has stays (and can be taken away).
  const mine = (p: PermissionInfo) => held.permissions.has(p.name) || (source?.permissions.includes(p.name) ?? false);

  function toggle(name: string, on: boolean) {
    const next = new Set(chosen);
    if (on) next.add(name); else next.delete(name);
    setChosen(next);
  }
  function setAll(on: boolean) {
    setChosen(on ? new Set(catalogue.filter(mine).map((p) => p.name)) : new Set());
  }

  // "Reload" after a conflict: the current role replaces what was typed.
  async function reload() {
    if (!role) return;
    const current = (await api.listRoles()).find((r) => r.key === role.key);
    if (!current) throw new Error(t("editConflict.gone"));
    setName(current.name);
    setDescription(current.description ?? "");
    setChosen(new Set(current.permissions));
    setVersion(current.version);
    setError("");
    clear();
    onReloaded?.();
  }

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setError("");
    try {
      const body = { name: name.trim(), description: description.trim(), permissions: Array.from(chosen).sort() };
      if (role) await api.updateRole(role.key, { ...body, ...(version ? { expected_version: version } : {}) }); else await api.createRole(body);
      onSaved(!role);
    } catch (err) {
      if (!capture(err)) setError(errorMessage(err, "common.saveFailed"));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal title={role ? roleLabel(role, t) : t("accessRoles.new")} onClose={onClose} wide>
      <form onSubmit={save} className="space-y-4">
        {locked && role?.builtin && <p className="rounded-md bg-slate-50 p-2 text-sm text-slate-600">{t("accessRoles.builtinHint")}</p>}
        <fieldset disabled={locked} className="min-w-0 space-y-4">
          <div className="grid gap-3 sm:grid-cols-2">
            <FieldGroup label={t("accessRoles.fieldName")}><Input required maxLength={80} value={name} onChange={(e) => setName(e.target.value)} /></FieldGroup>
            <FieldGroup label={t("accessRoles.fieldDescription")}><Input maxLength={300} value={description} onChange={(e) => setDescription(e.target.value)} /></FieldGroup>
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-sm font-medium text-slate-700">{t("accessRoles.fieldPermissions")} <span className="font-normal text-slate-500">({t("accessRoles.permissionCount", { count: chosen.size, total: catalogue.length })})</span></span>
            {!locked && (
              <span className="flex gap-1">
                <Button type="button" variant="ghost" onClick={() => setAll(true)}>{t("accessRoles.selectAll")}</Button>
                <Button type="button" variant="ghost" onClick={() => setAll(false)}>{t("accessRoles.selectNone")}</Button>
              </span>
            )}
          </div>
          {!locked && <p className="text-xs text-slate-500">{t("accessRoles.changeNow")} {t("accessRoles.onlyYours")}</p>}
          <div className="max-h-[50vh] space-y-4 overflow-y-auto pr-1">
            {areas.map((area) => (
              <div key={area}>
                <h3 className="mb-1 text-sm font-medium text-slate-700">{t(`accessRoles.area.${area}`)}</h3>
                <ul className="space-y-1">
                  {TIERS.flatMap((tier) => catalogue.filter((p) => p.area === area && p.tier === tier)).map((p) => (
                    <li key={p.name}>
                      <label className="flex items-start gap-2 text-sm">
                        <input
                          type="checkbox"
                          className="mt-1"
                          checked={chosen.has(p.name)}
                          disabled={!mine(p)}
                          onChange={(e) => toggle(p.name, e.target.checked)}
                          aria-describedby={undefined}
                        />
                        <span>
                          <span className="mr-1.5 inline-flex align-middle"><Badge tone={p.tier === "admin" ? "danger" : p.tier === "deploy" ? "warning" : p.tier === "prepare" ? "info" : "neutral"}>{t(`accessRoles.tier.${p.tier}`)}</Badge></span>
                          {t(`accessRoles.perm.${p.name}`)}
                          {!mine(p) && !locked && <span className="ml-1 text-xs text-slate-400">({t("accessRoles.notYours")})</span>}
                          {p.secret && <span className="ml-1 text-xs text-slate-400">· {t("accessRoles.secretHint")}</span>}
                        </span>
                      </label>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </fieldset>
        {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
        {conflict && <ConflictNotice conflict={conflict} onReload={reload} />}
        <div className="flex justify-end gap-2 pt-2">
          <Button type="button" variant="ghost" onClick={onClose}>{locked ? t("common.close") : t("common.cancel")}</Button>
          {!locked && <Button type="submit" disabled={saving || !name.trim()} loading={saving}>{t("common.save")}</Button>}
        </div>
      </form>
    </Modal>
  );
}
