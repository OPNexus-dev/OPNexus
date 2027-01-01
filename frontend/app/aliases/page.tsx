"use client";

import { useOnConfirmationsChanged } from "@/lib/pendingConfirmations";
import { LongLines } from "@/components/LongLines";
import { useDirty } from "@/lib/useDirty";
import { useConfirm } from "@/components/ui/Confirm";
import { ApprovalBadge, useApproval } from "@/components/ApprovalRequestDialog";
import { Tooltip, InfoTip } from "@/components/ui/Tooltip";
import { useEffect, useMemo, useRef, useState } from "react";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { Suspense } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Plus,
  Pencil,
  History,
  Link2,
  Copy,
  Rocket,
  RotateCcw,
  ShieldCheck,
  Tags,
  Trash2,
  XCircle,
  Download,
} from "lucide-react";
import { WorkflowBadge, workflowStates } from "@/components/WorkflowBadge";
import { useLanguage } from "@/components/LanguageProvider";
import { AliasReview } from "@/components/AliasReview";
import { CategoryPicker } from "@/components/CategoryPicker";
import { CategoryTags } from "@/components/CategoryTags";
import { categoryIdsOf, categoryIdsOfSnapshot } from "@/lib/categoryAssign";
import { useCategories } from "@/lib/useCategories";
import { AliasUsageModal } from "@/components/AliasUsageModal";
import { LiveAliasesDrift } from "@/components/LiveAliasesDrift";
import { AdoptObjectsModal } from "@/components/AdoptObjectsModal";
import { AliasNameOnFirewalls } from "@/components/AliasNameOnFirewalls";
import { Button } from "@/components/ui/Button";
import { useCan } from "@/lib/usePermissions";
import { Card } from "@/components/ui/Card";
import { EmptyState } from "@/components/ui/EmptyState";
import { FieldGroup, Input, Select } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { FilterBar } from "@/components/ui/FilterBar";
import { PageHeader } from "@/components/ui/PageHeader";
import { AreaNav } from "@/components/AreaNav";
import { areaViewOf } from "@/lib/subpages";
import { useToast } from "@/components/ui/Toast";
import { useReadOnlyFor } from "@/lib/useReadOnly";
import { deploymentStillOpen } from "@/lib/deployOutcome";
import { Loading } from "@/components/ui/Loading";
import {
  api,
  ApiError,
  DeploymentResult,
  DeviceGroup,
  Host,
  PolicyAlias,
  PolicyAliasCreate,
  PolicyAliasType,
  PolicyHierarchyGroup,
  IpVersion,
} from "@/lib/api";
import { GeoIpFields } from "@/components/GeoIpFields";
import { AliasLoadedCheck } from "@/components/AliasLoadedCheck";
import { ALIAS_NAME_MAX, aliasNameProblem } from "@/lib/aliasName";
import { useRolledBackToast } from "@/lib/useRolledBackToast";
import { WriteLock } from "@/components/ui/WriteLock";
import { FormError } from "@/components/ui/FormError";
import { canConfirm, confirmToast, windowHasRunOut } from "@/lib/deployWindow";

const emptyForm: PolicyAliasCreate = {
  name: "",
  type: "host",
  content: "",
  description: "",
  enabled: true,
  target_host_ids: [],
  target_group_ids: [],
  policy_hierarchy_group_id: null,
  category_ids: null,
};

const aliasTypes: PolicyAliasType[] = ["host", "network", "port", "networkgroup", "mac", "asn", "geoip", "url", "urltable"];
// Types whose content the firewall fetches or derives itself: what it loaded is only known afterwards.
const outsideTypes: PolicyAliasType[] = ["geoip", "url", "urltable"];
const UPDATE_DAYS = [1 / 24, 0.25, 0.5, 1, 7];

export default function AliasesPage() {
  const { t } = useLanguage();
  return (
    <Suspense fallback={<Loading>{t("aliases.loading")}</Loading>}>
      <AliasesContent />
    </Suspense>
  );
}

function AliasesContent() {
  const { t, errorMessage } = useLanguage();
  const confirmAction = useConfirm();
  const approval = useApproval();
  const typeLabel = (type: string) => (aliasTypes.includes(type as PolicyAliasType) ? t(`aliases.type.${type}`) : type);
  const typeHint = (type: PolicyAliasType) => t(`aliases.hint.${type}`);
  const readOnly = useReadOnlyFor("policy.write");
  const canDeploy = useCan("policy.deploy");
  const [showAdopt, setShowAdopt] = useState(false);
  const [usageFor, setUsageFor] = useState<{ id: string; name: string } | null>(null);
  const toast = useToast();
  const router = useRouter();
  const params = useSearchParams();
  const groupFilter = params.get("group") ?? "";
  const aliasFilter = params.get("alias") ?? "";
  const [stateFilter, setStateFilter] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("");
  const categories = useCategories();
  const autoOpened = useRef("");
  const [aliases, setAliases] = useState<PolicyAlias[] | null>(null);
  useRolledBackToast(aliases, (alias) => alias.name);          // the same warning toast as the rules page when the window ran out and the server took the change back
  const [hosts, setHosts] = useState<Host[]>([]);
  const [groups, setGroups] = useState<DeviceGroup[]>([]);
  const [hierarchyGroups, setHierarchyGroups] = useState<PolicyHierarchyGroup[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [showModal, setShowModal] = useState(false);
  const [form, setForm] = useState<PolicyAliasCreate>(emptyForm);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const nameProblem = aliasNameProblem(form.name);
  const [editing, setEditing] = useState<PolicyAlias | null>(null);
  // One editor session per opening: editing an existing item, "Save" stays grey until the form differs from what the editor opened with.
  // A restored older revision opens different from the stored item, so it is savable at once.
  const [session, setSession] = useState<{ restored: boolean } | null>(null);
  const dirty = useDirty(form, session);
  const [review, setReview] = useState<{ alias: PolicyAlias; mode: "preview" | "history" } | null>(null);
  const [search, setSearch] = useState("");
  const [confirmingId, setConfirmingId] = useState<string | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const activeTab = areaViewOf("aliases", usePathname());      // /aliases or /aliases/live

  const hostsById = useMemo(() => new Map(hosts.map((h) => [h.id, h])), [hosts]);

  useOnConfirmationsChanged(() => load());

  async function load() {
    try {
      const [aliasList, hostList, groupList, hierarchyGroupList] = await Promise.all([api.listAliases(), api.listHosts(), api.listGroups(), api.listPolicyHierarchyGroups()]);
      setGroups(groupList);
      setHierarchyGroups(hierarchyGroupList);
      setAliases(aliasList);
      setHosts(hostList);
      setError(null);
    } catch (e) {
      setError(errorMessage(e, "aliases.loadFailed"));
    }
  }

  useEffect(() => {
    load();
  }, []);

  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);

  const aliasesRef = useRef(aliases);
  aliasesRef.current = aliases;
  useEffect(() => {
    const t = setInterval(() => {
      const hasPending = aliasesRef.current?.some((a) => a.deployments.some(deploymentStillOpen));
      if (hasPending) load();
    }, 5000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    const key = params.toString();
    if (aliases !== null && params.get("new") === "1" && key !== autoOpened.current) {
      autoOpened.current = key;
      openEditor(null);
      const query = new URLSearchParams(params.toString());
      query.delete("new");
      router.replace(`/aliases${query.size ? `?${query.toString()}` : ""}`, { scroll: false });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [params, aliases]);

  // The type's own settings only: the others are sent empty (the server drops them too).
  function payload(): PolicyAliasCreate {
    return {
      ...form,
      proto: form.type === "geoip" ? form.proto ?? ["IPv4", "IPv6"] : form.type === "asn" ? form.proto ?? null : null,
      update_days: form.type === "urltable" ? form.update_days ?? 1 : null,
    };
  }

  // Changing between a type whose content is typed and one that is picked empties the field: country codes are no URLs.
  function changeType(type: PolicyAliasType) {
    setForm((f) => ({ ...f, type, proto: null, content: outsideTypes.includes(type) !== outsideTypes.includes(f.type) || type === "geoip" || f.type === "geoip" ? "" : f.content }));
  }

  const formHostIds = Array.from(new Set([...form.target_host_ids, ...groups.filter((g) => form.target_group_ids.includes(g.id)).flatMap((g) => g.host_ids)]));

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setFormError(null);
    try {
      if (editing) await api.updateAlias(editing.id, payload(), editing.updated_at);
      else await api.createAlias(payload());
      setShowModal(false);
      setForm(emptyForm);
      await load();
    } catch (err) {
      setFormError(errorMessage(err, "aliases.createFailed"));
    } finally {
      setSaving(false);
    }
  }

  function openEditor(alias: PolicyAlias | null, copy = false, restored?: PolicyAliasCreate) {
    setEditing(copy ? null : alias);
    setSession({ restored: !!restored });
    const candidate: PolicyAliasCreate =
      restored ? { ...restored, category_ids: categoryIdsOfSnapshot(restored) } :
      (alias
        ? { ...alias, category_ids: categoryIdsOf(alias), name: copy ? `${alias.name}_copy`.slice(0, 64) : alias.name }
        : { ...emptyForm, target_group_ids: groupFilter && groups.some((g) => g.id === groupFilter) ? [groupFilter] : [] });
    const available = restored
      ? {
          ...candidate,
          target_host_ids: candidate.target_host_ids.filter((id) => hosts.some((h) => h.id === id)),
          target_group_ids: candidate.target_group_ids.filter((id) => groups.some((g) => g.id === id)),
          policy_hierarchy_group_id: hierarchyGroups.some((g) => g.id === candidate.policy_hierarchy_group_id) ? candidate.policy_hierarchy_group_id : null,
        }
      : candidate;
    setForm(available);
    setFormError(
      available.target_host_ids.length !== candidate.target_host_ids.length ||
        available.target_group_ids.length !== candidate.target_group_ids.length
        || available.policy_hierarchy_group_id !== candidate.policy_hierarchy_group_id
        ? t("rules.staleTargets")
        : null
    );
    setReview(null);
    setShowModal(true);
  }

  async function handleConfirm(id: string) {
    setConfirmingId(id);
    try {
      const out = await api.confirmAlias(id);
      await load();
      toast.show(...confirmToast(out, t));
    } catch (err) {
      setError(errorMessage(err, "rules.confirmFailed"));
    } finally {
      setConfirmingId(null);
    }
  }

  async function handleDelete(id: string) {
    const neverRolledOut = (aliases?.find((a) => a.id === id)?.deployments.length ?? 1) === 0;          // a draft that never reached a firewall (RV18a, U2)
    if (!(await confirmAction(t(neverRolledOut ? "aliases.deleteConfirmDraft" : "aliases.deleteConfirm"), { danger: true }))) return;
    const name = aliases?.find((a) => a.id === id)?.name;
    try {
      const out = await approval.guard(() => api.deleteAlias(id));
      if (out.pending) return;
      await load();
      toast.show(name ? t("aliases.deletedNamed", { name }) : t("aliases.deleted"), "success");
    } catch (e) {
      if (e instanceof ApiError && e.code === "ALIAS_STILL_USED_KEEPABLE") await deleteKeepingFirewall(id, e.params ?? {}, name);
      else setError(errorMessage(e, "common.deleteFailed"));
    }
  }

  // Used, never rolled out, and every firewall concerned has this alias already: only the OPNexus entry goes.
  async function deleteKeepingFirewall(id: string, p: Record<string, string>, name?: string) {
    const differs = p.differs ? `\n\n${t("aliases.keepDiffers", { hosts: p.differs })}` : "";
    const question = t("aliases.keepConfirm", { count: Number(p.count), names: p.names, hosts: p.hosts }) + differs;
    if (!(await confirmAction(question, { danger: true }))) return;
    try {
      const out = await approval.guard(() => api.deleteAlias(id, true));
      if (out.pending) return;
      await load();
      toast.show(name ? t("aliases.deletedNamed", { name }) : t("aliases.deleted"), "success");
    } catch (e) {
      setError(errorMessage(e, "common.deleteFailed"));
    }
  }

  function toggleTarget(id: string) {
    setForm((f) => ({
      ...f,
      target_host_ids: f.target_host_ids.includes(id) ? f.target_host_ids.filter((x) => x !== id) : [...f.target_host_ids, id],
    }));
  }

  function secondsLeft(deadline: string): number {
    return Math.max(0, Math.round((new Date(deadline).getTime() - now) / 1000));
  }

  const selectedGroup = groups.find((g) => g.id === groupFilter);
  const groupAliases = (aliases ?? []).filter((a) => !groupFilter || a.target_group_ids.includes(groupFilter));
  const visibleAliases = groupAliases.filter(
    (a) =>
      (!aliasFilter || a.id === aliasFilter) &&
      (!stateFilter || a.workflow_state === stateFilter) &&
      (!categoryFilter || (a.category_ids ?? []).includes(categoryFilter)) &&
      [a.name, a.description, a.content].join(" ").toLowerCase().includes(search.toLowerCase())
  );

  return (
    <div>
      <PageHeader
        title={selectedGroup ? t("aliases.titleNamed", { name: selectedGroup.name }) : t("aliases.title")}
        info={t("aliases.subtitle")}
        actions={
          <>
            {aliasFilter && (
              <Button variant="ghost" onClick={() => router.push(groupFilter ? `/aliases?group=${groupFilter}` : "/aliases")}>
                {t("aliases.showAll")}
              </Button>
            )}
            {activeTab === "managed" && (
              <>
                <WriteLock permission="policy.write">
                  <Button variant="outline" onClick={() => setShowAdopt(true)} disabled={readOnly}>
                    <Download size={16} />
                    {t("adopt.button")}
                  </Button>
                </WriteLock>
                <WriteLock permission="policy.write">
                  <Button disabled={readOnly} onClick={() => openEditor(null)}>
                    <Plus size={16} />
                    {t("aliases.new")}
                  </Button>
                </WriteLock>
              </>
            )}
          </>
        }
        tabs={<AreaNav area="aliases" active={activeTab} />}
      />

      {usageFor && <AliasUsageModal aliasId={usageFor.id} aliasName={usageFor.name} onClose={() => setUsageFor(null)} />}
      {showAdopt && <AdoptObjectsModal kind="aliases" hosts={hosts} onClose={() => setShowAdopt(false)} onAdopted={load} />}

      {activeTab === "live" ? (
        <LiveAliasesDrift />
      ) : (
        <>

      {error && (
        <div className="mb-4">
          <p role="alert" className="text-sm text-red-600">
            {error}
          </p>
          <Button variant="ghost" onClick={load}>
            {t("rules.retry")}
          </Button>
        </div>
      )}

      <FilterBar
        className="mb-4"
        search={{ value: search, onChange: setSearch, placeholder: t("aliases.searchPlaceholder"), label: t("aliases.searchLabel") }}
        filters={[
          { key: "state", label: t("rules.stateFilter"), value: stateFilter, onChange: setStateFilter, allLabel: t("rules.allStates"), options: workflowStates.map((value) => ({ value, label: t(`workflow.${value}`) })) },
          ...((categories.list ?? []).length > 0 ? [{ key: "category", label: t("categoryAssign.filter"), value: categoryFilter, onChange: setCategoryFilter, allLabel: t("categoryAssign.allCategories"), options: (categories.list ?? []).map((c) => ({ value: c.id, label: c.name })) }] : []),
        ]}
        onReset={() => { setSearch(""); setStateFilter(""); setCategoryFilter(""); }}
      />

      <div className="flex flex-col gap-4">
        {aliases === null && !error && <Card className="p-6"><Loading>{t("aliases.loading")}</Loading></Card>}
        {aliases !== null && visibleAliases.length === 0 && (
          <EmptyState
            icon={Tags}
            title={groupAliases.length === 0 ? t("aliases.none") : t("aliases.noMatch")}
            action={groupAliases.length === 0 ? (
              <WriteLock permission="policy.write"><Button disabled={readOnly} onClick={() => openEditor(null)}>{t("aliases.createFirst")}</Button></WriteLock>
            ) : (
              <Button variant="ghost" onClick={() => { setSearch(""); setStateFilter(""); setCategoryFilter(""); }}>
                {t("rules.resetSelection")}
              </Button>
            )}
          />
        )}
        <fieldset disabled={readOnly} className="contents">
        {visibleAliases.map((alias) => {
          return (
            <Card key={alias.id} className="p-5">
              <div className="flex flex-col items-start justify-between gap-4 sm:flex-row">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="font-mono font-medium text-slate-900">{alias.name}</h2>
                    <span className="rounded-full bg-slate-100 px-2.5 py-0.5 text-xs text-slate-600">{typeLabel(alias.type)}</span>
                    <WorkflowBadge state={alias.workflow_state} />
                    <ApprovalBadge kind="alias" id={alias.id} />
                  </div>
                  {alias.description && <p className="mt-1 text-sm text-slate-500">{alias.description}</p>}
                  <LongLines className="mt-1 whitespace-pre-wrap font-mono text-xs text-slate-500" text={alias.content || t("aliases.empty")} />
                  <p className="mt-2 text-xs text-slate-500">
                    {t("rules.targets", { active: alias.workflow_counts.active_targets, total: alias.workflow_counts.targets })}
                    {alias.workflow_counts.retained > 0 ? t("rules.retainedTargets", { count: alias.workflow_counts.retained }) : ""}
                    {!alias.enabled ? t("aliases.disabledSuffix") : ""}
                  </p>
                  <CategoryTags ids={alias.category_ids} categories={categories.byId} className="mt-2" />
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {alias.policy_hierarchy_group_id && (
                      <span className="rounded-full bg-violet-50 px-2.5 py-0.5 text-xs text-violet-800">
                        {t("rules.hierarchyTag", { name: hierarchyGroups.find((g) => g.id === alias.policy_hierarchy_group_id)?.name ?? alias.policy_hierarchy_group_id.slice(0, 8) })}
                      </span>
                    )}
                    {alias.target_group_ids.map((id) => (
                      <span key={id} className="rounded-full bg-blue-50 px-2.5 py-0.5 text-xs text-blue-800">
                        {t("rules.groupTag", { name: groups.find((g) => g.id === id)?.name ?? id.slice(0, 8) })}
                      </span>
                    ))}
                    {alias.target_host_ids.map((id) => (
                      <span key={id} className="rounded-full bg-slate-100 px-2.5 py-0.5 text-xs text-slate-600">
                        {hostsById.get(id)?.name ?? id.slice(0, 8)}
                      </span>
                    ))}
                  </div>
                </div>
                <div className="flex shrink-0 flex-wrap gap-2">
                  <Button
                    variant="outline"
                    onClick={() => openEditor(alias)}
                    disabled={alias.deployments.some((d) => ["pending", "revert_failed"].includes(d.status))}
                  >
                    <Pencil size={14} />
                    {t("rules.edit")}
                  </Button>
                  <WriteLock permission="policy.deploy"><Button onClick={() => setReview({ alias, mode: "preview" })} disabled={!canDeploy}>
                    <Rocket size={14} />
                    {t("rules.reviewPush")}
                  </Button></WriteLock>
                  <Tooltip content={t("aliases.historyTitle")}><Button variant="ghost" onClick={() => setReview({ alias, mode: "history" })} aria-label={t("aliases.historyTitle")}><History size={14} /></Button></Tooltip>
                  <Tooltip content={t("aliases.usage.button")}><Button variant="ghost" onClick={() => setUsageFor({ id: alias.id, name: alias.name })} aria-label={t("aliases.usage.button")}><Link2 size={14} /></Button></Tooltip>
                  <Tooltip content={t("aliases.duplicateTitle")}><Button variant="ghost" onClick={() => openEditor(alias, true)} aria-label={t("aliases.duplicateTitle")}><Copy size={14} /></Button></Tooltip>
                  <Button variant="dangerSubtle" onClick={() => handleDelete(alias.id)}>
                    <Trash2 size={14} />
                    {t("rules.delete")}
                  </Button>
                </div>
              </div>

              {alias.deployments.length > 0 && (
                <div className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-1.5 border-t border-slate-100 pt-3">
                  <p className="text-xs font-medium uppercase tracking-wide text-slate-400">{t("rules.deployResult")}</p>
                  <ul className="flex flex-wrap gap-x-5 gap-y-1.5">
                    {alias.deployments.map((d) => (
                      <DeploymentRow key={d.host_id} deployment={d} secondsLeft={secondsLeft} />
                    ))}
                  </ul>
                  {canConfirm(alias.deployments, now) && (
                    <Button className="ml-auto" variant="secondary" onClick={() => handleConfirm(alias.id)} disabled={confirmingId === alias.id}>
                      <ShieldCheck size={14} />
                      {confirmingId === alias.id ? t("rules.confirming") : t("rules.confirm")}
                    </Button>
                  )}
                  {windowHasRunOut(alias.deployments, now) && <span className="ml-auto text-xs font-medium text-amber-800">{t("rules.windowRanOut")}</span>}
                </div>
              )}
              {outsideTypes.includes(alias.type) && alias.deployments.some((d) => d.status === "pending" || d.status === "success") && (
                <AliasLoadedCheck aliasId={alias.id} pending={alias.deployments.some((d) => d.status === "pending")} />
              )}
            </Card>
          );
        })}
        </fieldset>
      </div>
        </>
      )}

      <fieldset disabled={readOnly} className="contents">
      {review && (
        <AliasReview
          alias={review.alias}
          mode={review.mode}
          onClose={() => setReview(null)}
          onDeployed={() => {
            setReview(null);
            load();
          }}
          onChanged={load}
          onRestore={(snapshot) => openEditor(review.alias, false, snapshot)}
        />
      )}
      {showModal && (
        <Modal title={editing ? t("aliases.editDraft") : t("aliases.new")} onClose={() => setShowModal(false)}>
          <form onSubmit={handleCreate} onChange={() => setFormError(null)} className="max-h-[70vh] space-y-4 overflow-y-auto pr-1">
            <FormError error={formError} />
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <FieldGroup label={t("hosts.name")}>
                <Input
                  required
                  pattern="[A-Za-z_][A-Za-z0-9_]{0,31}"
                  title={t("aliases.nameHint")}
                  value={form.name}
                  onChange={(e) => setForm({ ...form, name: e.target.value })}
                  placeholder="Web_Backends"
                  aria-invalid={nameProblem ? true : undefined}
                  aria-describedby="alias-name-rule"
                />
                {/* The rule stays on the page (not only in the browser's bubble); a name that is too long is not cut silently but named (RV21b U2/U3). */}
                <p id="alias-name-rule" className={`mt-1 text-xs ${nameProblem ? "text-red-700" : "text-slate-500"}`} role={nameProblem ? "alert" : undefined}>
                  {nameProblem === "tooLong" ? t("aliases.nameTooLong", { count: form.name.length, max: ALIAS_NAME_MAX }) : t("aliases.nameHint")}
                </p>
              </FieldGroup>
              <FieldGroup label={t("aliases.typeLabel")}>
                <Select value={form.type} onChange={(e) => changeType(e.target.value as PolicyAliasType)}>
                  {aliasTypes.map((value) => (
                    <option key={value} value={value}>
                      {typeLabel(value)}
                    </option>
                  ))}
                </Select>
              </FieldGroup>
            </div>
            {!editing && !nameProblem && <AliasNameOnFirewalls name={form.name} onAdopt={() => { setShowModal(false); setShowAdopt(true); }} />}
            <FieldGroup label={t("common.description")}>
              <Input value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} placeholder="Webserver Backends" />
            </FieldGroup>
            {form.type === "geoip" ? (
              <GeoIpFields content={form.content} onContent={(content) => setForm((f) => ({ ...f, content }))}
                proto={form.proto ?? ["IPv4", "IPv6"]} onProto={(proto) => setForm((f) => ({ ...f, proto }))} hostIds={formHostIds} />
            ) : (
              <FieldGroup label={t(outsideTypes.includes(form.type) ? "aliases.urls" : "aliases.content")} hint={outsideTypes.includes(form.type) ? t("aliases.urlSecretHint") : undefined}>
                <textarea
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900 shadow-sm focus:border-sky-500 focus:outline-none focus:ring-1 focus:ring-sky-500"
                  rows={outsideTypes.includes(form.type) ? 3 : 5}
                  value={form.content}
                  onChange={(e) => setForm({ ...form, content: e.target.value })}
                  placeholder={outsideTypes.includes(form.type) ? "https://example.org/list.txt" : typeHint(form.type)}
                />
                <p className="mt-1 text-xs text-slate-500">{typeHint(form.type)}</p>
              </FieldGroup>
            )}
            {form.type === "asn" && (
              <FieldGroup label={t("asnAlias.versions")}>
                {/* Empty: OPNexus sets no restriction. "Both" only exists when both are stored (taken over from a firewall). */}
                <Select value={form.proto?.length === 2 ? "both" : form.proto?.[0] ?? ""}
                  onChange={(e) => setForm({ ...form, proto: e.target.value === "both" ? ["IPv4", "IPv6"] : e.target.value ? [e.target.value as IpVersion] : null })}>
                  <option value="">{t("asnAlias.none")}</option>
                  {form.proto?.length === 2 && <option value="both">{t("asnAlias.both")}</option>}
                  <option value="IPv4">{t("asnAlias.IPv4")}</option>
                  <option value="IPv6">{t("asnAlias.IPv6")}</option>
                </Select>
              </FieldGroup>
            )}
            {form.type === "urltable" && (
              <FieldGroup label={t("aliases.updateEvery")}>
                <Select value={String(form.update_days ?? 1)} onChange={(e) => setForm({ ...form, update_days: Number(e.target.value) })}>
                  {Array.from(new Set([...UPDATE_DAYS, form.update_days ?? 1])).sort((a, b) => a - b).map((days) => (
                    <option key={days} value={String(days)}>
                      {days >= 1 ? t("aliases.everyDays", { count: Math.round(days * 100) / 100 }) : t("aliases.everyHours", { count: Math.round(days * 24 * 10) / 10 })}
                    </option>
                  ))}
                </Select>
              </FieldGroup>
            )}
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={form.enabled} onChange={(e) => setForm({ ...form, enabled: e.target.checked })} />
              {t("aliases.active")}
            </label>
            <CategoryPicker kind="alias" value={form.category_ids ?? null} onChange={(next) => setForm({ ...form, category_ids: next })} categories={categories.list} failed={categories.failed} />
            <FieldGroup label={t("rules.deviceGroups")}>
              <div className="space-y-2 rounded-lg border border-slate-200 p-3">
                {groups.length === 0 && <p className="text-sm text-slate-500">{t("rules.createGroupsHint")}</p>}
                {groups.map((group) => (
                  <label key={group.id} className="flex items-center gap-2 text-sm">
                    <input
                      type="checkbox"
                      checked={form.target_group_ids.includes(group.id)}
                      onChange={() =>
                        setForm((f) => ({
                          ...f,
                          target_group_ids: f.target_group_ids.includes(group.id)
                            ? f.target_group_ids.filter((id) => id !== group.id)
                            : [...f.target_group_ids, group.id],
                        }))
                      }
                    />
                    {t("rules.groupHosts", { name: group.name, count: group.host_ids.length })}
                  </label>
                ))}
              </div>
            </FieldGroup>
            <FieldGroup label={t("rules.hierarchyOptional")} hint={t("aliases.hierarchyHint")}>
              <Select value={form.policy_hierarchy_group_id ?? ""} onChange={(e) => setForm({ ...form, policy_hierarchy_group_id: e.target.value || null })}>
                <option value="">{t("rules.noInheritance")}</option>
                {hierarchyGroups.map((group) => <option key={group.id} value={group.id}>{t("rules.andSubgroups", { name: group.name })}</option>)}
              </Select>
            </FieldGroup>
            <FieldGroup label={t("rules.additionalTargets")}>
              <div className="space-y-1.5 rounded-lg border border-slate-200 p-3">
                {hosts.length === 0 && <p className="text-sm text-slate-400">{t("rules.noHosts")}</p>}
                {hosts.map((host) => {
                  const coveringGroups = groups.filter((g) => form.target_group_ids.includes(g.id) && g.host_ids.includes(host.id));
                  return (
                    <label key={host.id} className="flex items-center gap-2 text-sm text-slate-700">
                      <input type="checkbox" checked={form.target_host_ids.includes(host.id)} onChange={() => toggleTarget(host.id)} />
                      {host.name}
                      {coveringGroups.length > 0 && (
                        <span className="text-xs text-slate-400">{t("aliases.coveredBy", { groups: coveringGroups.map((g) => g.name).join(", ") })}</span>
                      )}
                    </label>
                  );
                })}
              </div>
            </FieldGroup>

            <div className="flex justify-end gap-2 pt-2">
              <Button type="button" variant="ghost" onClick={() => setShowModal(false)}>
                {t("common.cancel")}
              </Button>
              <Button type="submit" disabled={saving || (!!editing && !session?.restored && !dirty)} loading={saving}>
                {saving ? t("common.saving") : t("rules.saveDraft")}
              </Button>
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
      {(d.status === "error" || d.status === "success") && d.message && <span className="text-slate-400">— {ts(d.message ?? "")}</span>}
    </li>
  );
}

function DeploymentIcon({ status }: { status: DeploymentResult["status"] }) {
  switch (status) {
    case "success":
      return <CheckCircle2 size={15} className="text-emerald-500" />;
    case "error":
    case "revert_failed":
      return <AlertTriangle size={15} className="text-red-500" />;
    case "pending":
      return <Clock size={15} className="text-flame-500" />;
    case "reverted":
      return <RotateCcw size={15} className="text-slate-400" />;
    default:
      return <XCircle size={15} className="text-red-500" />;
  }
}

