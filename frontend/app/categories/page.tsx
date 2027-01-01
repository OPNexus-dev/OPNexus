"use client";

import { useOnConfirmationsChanged } from "@/lib/pendingConfirmations";
import { useConfirm } from "@/components/ui/Confirm";
import { ApprovalBadge, useApproval } from "@/components/ApprovalRequestDialog";
import { Tooltip } from "@/components/ui/Tooltip";
import { WorkflowBadge } from "@/components/WorkflowBadge";
import { useLanguage } from "@/components/LanguageProvider";
import { CategoryReview } from "@/components/CategoryReview";
import { AdoptObjectsModal } from "@/components/AdoptObjectsModal";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { EmptyState } from "@/components/ui/EmptyState";
import { FieldGroup, Input } from "@/components/ui/Field";
import { Loading } from "@/components/ui/Loading";
import { Modal } from "@/components/ui/Modal";
import { AreaNav } from "@/components/AreaNav";
import { PageHeader } from "@/components/ui/PageHeader";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { useToast } from "@/components/ui/Toast";
import { api, CategoryCreate, DeploymentResult, DeviceGroup, FirewallCategory, Host } from "@/lib/api";
import { useRolledBackToast } from "@/lib/useRolledBackToast";
import { useDirty } from "@/lib/useDirty";
import { useReadOnlyFor } from "@/lib/useReadOnly";
import { AlertTriangle, CheckCircle2, Clock, Download, History, Pencil, Plus, RotateCcw, Rocket, ShieldCheck, Tag, Trash2, XCircle } from "lucide-react";
import { Suspense, useEffect, useRef, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { canConfirm, confirmToast, windowHasRunOut } from "@/lib/deployWindow";

const emptyForm: CategoryCreate = { name: "", color: "", target_host_ids: [], target_group_ids: [] };
const HEX = /^[0-9a-fA-F]{6}$/;

export default function CategoriesPage() {
  const { t } = useLanguage();
  return <Suspense fallback={<Loading>{t("common.loading")}</Loading>}><CategoriesContent /></Suspense>;
}

/** Firewall categories (1.47, B-1a): the label of firewall rules, kept centrally by name and colour. Same flow as an alias: draft, preview, rollout with automatic revert, confirm. */
function CategoriesContent() {
  const { t, errorMessage } = useLanguage();
  const confirmAction = useConfirm();
  const approval = useApproval();
  const toast = useToast();
  const readOnly = useReadOnlyFor("policy.write");
  const lacksRead = useMissingPermission("policy.read");
  const lacksWrite = useMissingPermission("policy.write");
  const lacksDeploy = useMissingPermission("policy.deploy");
  const params = useSearchParams();
  const router = useRouter();
  const categoryFilter = params.get("category") ?? "";
  const [categories, setCategories] = useState<FirewallCategory[] | null>(null);
  useRolledBackToast(categories, (category) => category.name);          // the same warning toast as the rules page when the window ran out and the server took the change back
  const [hosts, setHosts] = useState<Host[]>([]);
  const [groups, setGroups] = useState<DeviceGroup[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [showAdopt, setShowAdopt] = useState(false);
  const [showModal, setShowModal] = useState(false);
  const [editing, setEditing] = useState<FirewallCategory | null>(null);
  const [form, setForm] = useState<CategoryCreate>(emptyForm);
  const [session, setSession] = useState<{ restored: boolean } | null>(null);
  const dirty = useDirty(form, session);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [review, setReview] = useState<{ category: FirewallCategory; mode: "preview" | "history" } | null>(null);
  const [confirmingId, setConfirmingId] = useState<string | null>(null);
  const [now, setNow] = useState(() => Date.now());

  useOnConfirmationsChanged(() => load());

  async function load() {
    try {
      const [list, hostList, groupList] = await Promise.all([api.listCategories(), api.listHosts(), api.listGroups()]);
      setCategories(list); setHosts(hostList); setGroups(groupList); setError(null);
    } catch (e) { setError(errorMessage(e, "rules.loadFailed")); }
  }
  useEffect(() => {
    if (lacksRead) return;
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lacksRead]);

  useEffect(() => { const timer = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(timer); }, []);
  // Re-fetch every 5 s only while some deployment is still waiting for its confirmation.
  const ref = useRef(categories);
  ref.current = categories;
  useEffect(() => {
    const timer = setInterval(() => { if (ref.current?.some((c) => c.deployments.some((d) => d.status === "pending"))) load(); }, 5000);
    return () => clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function openEditor(category: FirewallCategory | null, restored?: CategoryCreate) {
    setEditing(category);
    setSession({ restored: !!restored });
    const candidate = restored ?? (category ? { name: category.name, color: category.color, target_host_ids: category.target_host_ids, target_group_ids: category.target_group_ids } : emptyForm);
    const available = restored ? {
      ...candidate,
      target_host_ids: candidate.target_host_ids.filter((id) => hosts.some((h) => h.id === id)),
      target_group_ids: candidate.target_group_ids.filter((id) => groups.some((g) => g.id === id)),
    } : candidate;
    setForm(available);
    setFormError(available.target_host_ids.length !== candidate.target_host_ids.length || available.target_group_ids.length !== candidate.target_group_ids.length ? t("rules.staleTargets") : null);
    setReview(null);
    setShowModal(true);
  }

  const colorInvalid = form.color !== "" && !HEX.test(form.color);

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    if (colorInvalid) return;
    setSaving(true); setFormError(null);
    try {
      const data = { ...form, color: form.color.toLowerCase() };
      if (editing) await api.updateCategory(editing.id, data, editing.updated_at);
      else await api.createCategory(data);
      setShowModal(false); setForm(emptyForm); await load();
    } catch (err) { setFormError(errorMessage(err, "rules.createFailed")); }
    finally { setSaving(false); }
  }

  async function handleConfirm(id: string) {
    setConfirmingId(id);
    try { const out = await api.confirmCategory(id); await load(); toast.show(...confirmToast(out, t)); }
    catch (err) { setError(errorMessage(err, "rules.confirmFailed")); }
    finally { setConfirmingId(null); }
  }

  async function handleDelete(category: FirewallCategory) {
    if (!(await confirmAction(t("categories.deleteConfirm"), { danger: true }))) return;
    try {
      const out = await approval.guard(() => api.deleteCategory(category.id));
      if (out.pending) return;
      await load(); toast.show(t("categories.deleted", { name: category.name }), "success");
    } catch (e) { setError(errorMessage(e, "common.deleteFailed")); }
  }

  const secondsLeft = (deadline: string) => Math.max(0, Math.round((new Date(deadline).getTime() - now) / 1000));
  const visible = (categories ?? []).filter((c) => !categoryFilter || c.id === categoryFilter);
  const hostName = (id: string) => hosts.find((h) => h.id === id)?.name ?? id.slice(0, 8);

  return (
    <div>
      <PageHeader
        title={t("categories.title")}
        info={t("categories.subtitle")}
        tabs={<AreaNav area="groups" active="categories" />}
        actions={!lacksRead && <>
          <PermissionLock missing={lacksWrite} text={t("categories.lockWrite")}>
            <Button variant="outline" onClick={() => setShowAdopt(true)} disabled={readOnly || !!lacksWrite}><Download size={16} />{t("adopt.button")}</Button>
          </PermissionLock>
          <PermissionLock missing={lacksWrite} text={t("categories.lockWrite")}>
            <Button onClick={() => openEditor(null)} disabled={readOnly || !!lacksWrite}><Plus size={16} />{t("categories.new")}</Button>
          </PermissionLock>
        </>}
      />
      {showAdopt && <AdoptObjectsModal kind="categories" hosts={hosts} onClose={() => setShowAdopt(false)} onAdopted={load} />}
      {lacksRead ? (
        <Card className="p-6"><p role="status" className="text-sm text-slate-600">{t("categories.lockRead")}</p></Card>
      ) : (
        <Card className="p-5">
          {error && <div className="mb-4"><p role="alert" className="text-sm text-red-600">{error}</p><Button variant="ghost" onClick={load}>{t("rules.retry")}</Button></div>}
          {categories === null && !error && <Loading>{t("rules.loading")}</Loading>}
          {categories !== null && categories.length === 0 && (
            <EmptyState icon={Tag} title={t("categories.none")}
              action={<PermissionLock missing={lacksWrite} text={t("categories.lockWrite")}><Button disabled={readOnly || !!lacksWrite} onClick={() => openEditor(null)}>{t("categories.createFirst")}</Button></PermissionLock>} />
          )}
          {categoryFilter && categories !== null && categories.length > 0 && <Button variant="ghost" onClick={() => router.push("/categories")}>{t("rules.showAll")}</Button>}
          <fieldset disabled={readOnly} className="contents">
            <ul className="divide-y divide-slate-100">
              {visible.map((category) => {
                return (
                  <li key={category.id} className="py-4 first:pt-0 last:pb-0">
                    <div className="flex flex-col items-start justify-between gap-4 sm:flex-row">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span aria-hidden="true" className="inline-block h-4 w-4 shrink-0 rounded border border-slate-300" style={{ backgroundColor: category.color ? `#${category.color}` : "transparent" }} />
                          <h2 className="break-all font-medium text-slate-900">{category.name}</h2>
                          <WorkflowBadge state={category.workflow_state} />
                          <ApprovalBadge kind="category" id={category.id} />
                          <span className="text-xs text-slate-500">{category.color ? `#${category.color}` : t("categories.colorNone")}</span>
                        </div>
                        <p className="mt-2 text-xs text-slate-500">{t("rules.targets", { active: category.workflow_counts.active_targets, total: category.workflow_counts.targets })}{category.workflow_counts.retained > 0 ? t("rules.retainedTargets", { count: category.workflow_counts.retained }) : ""}</p>
                        <div className="mt-2 flex flex-wrap gap-1.5">
                          {category.target_group_ids.map((id) => <span key={id} className="rounded-full bg-blue-50 px-2.5 py-0.5 text-xs text-blue-800">{t("rules.groupTag", { name: groups.find((g) => g.id === id)?.name ?? id.slice(0, 8) })}</span>)}
                          {category.target_host_ids.map((id) => <span key={id} className="rounded-full bg-slate-100 px-2.5 py-0.5 text-xs text-slate-600">{hostName(id)}</span>)}
                        </div>
                      </div>
                      <div className="flex shrink-0 flex-wrap gap-2">
                        <Button variant="outline" onClick={() => openEditor(category)} disabled={category.deployments.some((d) => ["pending", "revert_failed"].includes(d.status))}><Pencil size={14} />{t("rules.edit")}</Button>
                        <PermissionLock missing={lacksDeploy} text={t("categories.lockDeploy")}>
                          <Button onClick={() => setReview({ category, mode: "preview" })} disabled={!!lacksDeploy}><Rocket size={14} />{t("rules.reviewPush")}</Button>
                        </PermissionLock>
                        <Tooltip content={t("rules.historyTitle")}><Button variant="ghost" onClick={() => setReview({ category, mode: "history" })} aria-label={t("rules.historyTitle")}><History size={14} /></Button></Tooltip>
                        <PermissionLock missing={lacksDeploy} text={t("categories.lockDeploy")}>
                          <Button variant="dangerSubtle" onClick={() => handleDelete(category)} disabled={!!lacksDeploy}><Trash2 size={14} />{t("rules.delete")}</Button>
                        </PermissionLock>
                      </div>
                    </div>
                    {category.deployments.length > 0 && (
                      <div className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-1.5 border-t border-slate-100 pt-3">
                        <p className="text-xs font-medium uppercase tracking-wide text-slate-400">{t("rules.deployResult")}</p>
                        <ul className="flex flex-wrap gap-x-5 gap-y-1.5">
                          {category.deployments.map((d) => <DeploymentRow key={d.host_id} deployment={d} secondsLeft={secondsLeft} />)}
                        </ul>
                        {canConfirm(category.deployments, now) && (
                          <Button className="ml-auto" variant="secondary" onClick={() => handleConfirm(category.id)} disabled={confirmingId === category.id}>
                            <ShieldCheck size={14} />{confirmingId === category.id ? t("rules.confirming") : t("rules.confirm")}
                          </Button>
                        )}
                        {windowHasRunOut(category.deployments, now) && <span className="ml-auto text-xs font-medium text-amber-800">{t("rules.windowRanOut")}</span>}
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          </fieldset>
        </Card>
      )}

      <fieldset disabled={readOnly} className="contents">
        {review && <CategoryReview category={review.category} mode={review.mode} onClose={() => setReview(null)} onDeployed={() => { setReview(null); load(); }} onChanged={load} onRestore={(snapshot) => openEditor(review.category, snapshot)} />}
        {showModal && (
          <Modal title={editing ? t("categories.editDraft") : t("categories.new")} onClose={() => setShowModal(false)}>
            <form onSubmit={handleSave} className="max-h-[70vh] space-y-4 overflow-y-auto pr-1">
              <FieldGroup label={t("categories.name")} hint={t("categories.nameHint")}>
                <Input required maxLength={64} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder={t("categories.namePlaceholder")} />
              </FieldGroup>
              <FieldGroup label={t("categories.color")} hint={t("categories.colorHint")}>
                <div className="flex flex-wrap items-center gap-2">
                  <input type="color" aria-label={t("categories.colorPick")} className="h-9 w-12 cursor-pointer rounded border border-slate-300 bg-transparent p-0.5"
                    value={HEX.test(form.color) ? `#${form.color.toLowerCase()}` : "#808080"} onChange={(e) => setForm({ ...form, color: e.target.value.replace("#", "") })} />
                  <Input aria-label={t("categories.colorHex")} className="w-32 font-mono" maxLength={7} spellCheck={false} placeholder="3366ff" value={form.color}
                    onChange={(e) => setForm({ ...form, color: e.target.value.replace("#", "") })} />
                  <Button type="button" variant="ghost" disabled={form.color === ""} onClick={() => setForm({ ...form, color: "" })}>{t("categories.colorNone")}</Button>
                </div>
                {colorInvalid && <p role="alert" className="mt-1 text-xs text-red-600">{t("categories.colorInvalid")}</p>}
              </FieldGroup>
              <FieldGroup label={t("rules.deviceGroups")}>
                <div className="space-y-2 rounded-lg border border-slate-200 p-3">
                  {groups.length === 0 && <p className="text-sm text-slate-500">{t("rules.createGroupsHint")}</p>}
                  {groups.map((group) => <label key={group.id} className="flex items-center gap-2 text-sm"><input type="checkbox" checked={form.target_group_ids.includes(group.id)} onChange={() => setForm((f) => ({ ...f, target_group_ids: f.target_group_ids.includes(group.id) ? f.target_group_ids.filter((id) => id !== group.id) : [...f.target_group_ids, group.id] }))} />{t("rules.groupHosts", { name: group.name, count: group.host_ids.length })}</label>)}
                </div>
              </FieldGroup>
              <FieldGroup label={t("rules.additionalTargets")}>
                <div className="space-y-1.5 rounded-lg border border-slate-200 p-3">
                  {hosts.length === 0 && <p className="text-sm text-slate-400">{t("rules.noHosts")}</p>}
                  {hosts.map((host) => {
                    const covering = groups.filter((g) => form.target_group_ids.includes(g.id) && g.host_ids.includes(host.id));
                    return (
                      <label key={host.id} className="flex items-center gap-2 text-sm text-slate-700">
                        <input type="checkbox" checked={form.target_host_ids.includes(host.id)} onChange={() => setForm((f) => ({ ...f, target_host_ids: f.target_host_ids.includes(host.id) ? f.target_host_ids.filter((x) => x !== host.id) : [...f.target_host_ids, host.id] }))} />
                        {host.name}
                        {covering.length > 0 && <span className="text-xs text-slate-400">{t("rules.coveredBy", { groups: covering.map((g) => g.name).join(", ") })}</span>}
                      </label>
                    );
                  })}
                </div>
              </FieldGroup>
              {formError && <p role="alert" className="text-sm text-red-600">{formError}</p>}
              <div className="flex justify-end gap-2 pt-2">
                <Button type="button" variant="ghost" onClick={() => setShowModal(false)}>{t("common.cancel")}</Button>
                <Button type="submit" disabled={saving || colorInvalid || (!!editing && !session?.restored && !dirty)} loading={saving}>{saving ? t("common.saving") : t("rules.saveDraft")}</Button>
              </div>
            </form>
          </Modal>
        )}
      </fieldset>
    </div>
  );
}

function DeploymentRow({ deployment, secondsLeft }: { deployment: DeploymentResult; secondsLeft: (deadline: string) => number }) {
  const { t, ts } = useLanguage();
  const d = deployment;
  return (
    <li className="flex items-center gap-2 text-sm">
      <DeploymentIcon status={d.status} />
      <span className="font-medium text-slate-700">{d.host_name}</span>
      {d.status === "pending" && d.revert_deadline && <span className="text-flame-600">{t("rules.expiresIn", { seconds: secondsLeft(d.revert_deadline) })}</span>}
      {d.status === "reverted" && <span className="text-slate-400">{t("rules.revertedNote")}</span>}
      {d.status === "revert_failed" && <span className="text-red-600">{t("rules.revertFailed", { message: ts(d.message ?? "") })}</span>}
      {(d.status === "error" || d.status === "success" || d.status === "pending") && d.message && <span className="text-slate-400">— {ts(d.message ?? "")}</span>}
    </li>
  );
}

function DeploymentIcon({ status }: { status: DeploymentResult["status"] }) {
  switch (status) {
    case "success": return <CheckCircle2 size={15} className="text-emerald-500" />;
    case "error":
    case "revert_failed": return <AlertTriangle size={15} className="text-red-500" />;
    case "pending": return <Clock size={15} className="text-flame-500" />;
    case "reverted": return <RotateCcw size={15} className="text-slate-400" />;
    default: return <XCircle size={15} className="text-red-500" />;
  }
}
