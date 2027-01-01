"use client";

import { useOnConfirmationsChanged } from "@/lib/pendingConfirmations";
import { useDirty } from "@/lib/useDirty";
import { useConfirm } from "@/components/ui/Confirm";
import { ApprovalBadge, useApproval } from "@/components/ApprovalRequestDialog";
import { Tooltip, InfoTip } from "@/components/ui/Tooltip";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { WorkflowBadge, workflowStates } from "@/components/WorkflowBadge";
import { useLanguage } from "@/components/LanguageProvider";
import { NptReview } from "@/components/NptReview";
import { AdoptObjectsModal } from "@/components/AdoptObjectsModal";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { EmptyState } from "@/components/ui/EmptyState";
import { FieldGroup, Input, Select } from "@/components/ui/Field";
import { formatDateTime } from "@/lib/format";
import { Modal } from "@/components/ui/Modal";
import { FilterBar } from "@/components/ui/FilterBar";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { SegmentedControl } from "@/components/ui/SegmentedControl";
import { StatChip } from "@/components/ui/StatChip";
import { useToast } from "@/components/ui/Toast";
import { LiveNat } from "@/components/LiveNat";
import {
  api,
  DeploymentResult,
  DeviceGroup,
  Host,
  InterfaceOption,
  Npt,
  NptCreate,
  PolicyHierarchyGroup,
} from "@/lib/api";
import { useRolledBackToast } from "@/lib/useRolledBackToast";
import { useInterfaceRoleOptions } from "@/lib/useInterfaceRoleOptions";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Plus,
  Pencil,
  History,
  Copy,
  Rocket,
  Network,
  RotateCcw,
  ShieldCheck,
  Trash2,
  XCircle,
  Download,
} from "lucide-react";
import { Suspense, useEffect, useMemo, useRef, useState } from "react";
import { streamHostLookups } from "@/lib/hostLookups";
import { useReadOnlyFor } from "@/lib/useReadOnly";
import { deploymentStillOpen } from "@/lib/deployOutcome";

import { Loading } from "@/components/ui/Loading";
import { canConfirm, confirmToast, windowHasRunOut } from "@/lib/deployWindow";

const emptyForm: NptCreate = {
  description: "",
  interface: "wan",
  source_net: "",
  destination_net: "",
  trackif: "",
  log: false,
  enabled: true,
  target_host_ids: [],
  target_group_ids: [],
  policy_hierarchy_group_id: null,
};

/** The line under the title: internal prefix, then what it becomes (the external prefix, the prefix of a track interface, or the interface address). */
function translation(rule: NptCreate, t: (key: string, params?: Record<string, string | number>) => string): string {
  const to = rule.destination_net || (rule.trackif ? t("nat.npt.trackShort", { interface: rule.trackif }) : t("nat.npt.interfaceAddress"));
  return `${rule.source_net} → ${to}`;
}

/** NPTv6 (1.47, B-6): IPv6-to-IPv6 prefix translation, stateless. Same flow as 1:1 NAT: draft, preview, rollout with automatic revert, confirm. */
export default function NptPanel() {
  const { t } = useLanguage();
  return <Suspense fallback={<Loading>{t("rules.loading")}</Loading>}><NptContent /></Suspense>;
}

function NptContent() {
  const { t, errorMessage, locale } = useLanguage();
  const confirmAction = useConfirm();
  const approval = useApproval();
  const readOnly = useReadOnlyFor("policy.write");
  const lacksWrite = useMissingPermission("policy.write");
  const lacksDeploy = useMissingPermission("policy.deploy");
  const [showAdopt, setShowAdopt] = useState(false);
  const toast = useToast();
  const router = useRouter();
  const params = useSearchParams();
  const groupFilter = params.get("group") ?? "";
  const ruleFilter = params.get("rule") ?? "";
  const [stateFilter, setStateFilter] = useState("");
  const autoOpened = useRef("");
  const [rules, setRules] = useState<Npt[] | null>(null);
  useRolledBackToast(rules, (rule) => rule.description);          // the same warning toast as the rules page when the window ran out and the server took the change back
  const [hosts, setHosts] = useState<Host[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [showModal, setShowModal] = useState(false);
  const [form, setForm] = useState<NptCreate>(emptyForm);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [editing, setEditing] = useState<Npt | null>(null);
  // One editor session per opening: editing an existing item, "Save" stays grey until the form differs from what the editor opened with.
  const [session, setSession] = useState<{ restored: boolean } | null>(null);
  const dirty = useDirty(form, session);
  const [groups, setGroups] = useState<DeviceGroup[]>([]);
  const [hierarchyGroups, setHierarchyGroups] = useState<PolicyHierarchyGroup[]>([]);
  const [review, setReview] = useState<{ rule: Npt; mode: "preview" | "history" } | null>(null);
  const [search, setSearch] = useState("");
  const [confirmingId, setConfirmingId] = useState<string | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const [activeTab, setActiveTab] = useState<"managed" | "live">("managed");
  const [interfaceOptions, setInterfaceOptions] = useState<InterfaceOption[]>([]);
  const roleOptions = useInterfaceRoleOptions();
  const [interfacesError, setInterfacesError] = useState<string | null>(null);
  const [manualInterface, setManualInterface] = useState(false);

  useEffect(() => {
    setActiveTab(params.get("tab") === "live" ? "live" : "managed");
  }, [params]);

  function setGroupFilter(id: string) {
    setSearch(""); setStateFilter("");
    const query = new URLSearchParams();
    if (id) query.set("group", id);
    router.push(`/nat/npt${query.size ? `?${query.toString()}` : ""}`);
  }

  useEffect(() => {
    const key = params.toString();
    if (rules !== null && params.get("new") === "1" && key !== autoOpened.current && (!groupFilter || groups.some(g => g.id === groupFilter))) {
      autoOpened.current = key;
      openEditor(null);
      const query = new URLSearchParams(params.toString());
      query.delete("new");
      router.replace(`/nat/npt${query.size ? `?${query.toString()}` : ""}`, { scroll: false });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [params, rules, groups, groupFilter]);

  const hostsById = useMemo(() => new Map(hosts.map((h) => [h.id, h])), [hosts]);

  useOnConfirmationsChanged(() => load());

  async function load() {
    try {
      const [ruleList, hostList, groupList, hierarchyGroupList] = await Promise.all([api.listNpts(), api.listHosts(), api.listGroups(), api.listPolicyHierarchyGroups()]);
      setGroups(groupList);
      setHierarchyGroups(hierarchyGroupList);
      setRules(ruleList);
      setHosts(hostList);
      setError(null);
    } catch (e) {
      setError(errorMessage(e, "rules.loadFailed"));
    }
  }

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Interface dropdown options, merged across every enabled host (see OneToOnePanel for the reasoning); keyed off the host-id set.
  const hostsRef = useRef(hosts);
  hostsRef.current = hosts;
  const enabledHostIdsKey = useMemo(
    () => hosts.filter((h) => h.enabled).map((h) => h.id).sort().join(","),
    [hosts]
  );
  useEffect(() => {
    if (!enabledHostIdsKey) {
      setInterfaceOptions([]);
      setInterfacesError(null);
      return;
    }
    // RV27: the choices are built from the firewalls that answered, as each one answers; an unreachable one only adds the note below the field.
    const ids = enabledHostIdsKey.split(",");
    return streamHostLookups(ids, {}, (state) => {
      setInterfaceOptions(state.interfaces);
      setInterfacesError(state.failedHostIds.length > 0 ? t("rules.interfacesUnavailable", { hosts: state.failedHostIds.map((id) => hostsRef.current.find((h) => h.id === id)?.name ?? id).join(", ") }) : null);
    });
  }, [enabledHostIdsKey, t]);

  // Live countdown display, ticking independently of the network poll below.
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);

  // Re-fetch every 5 s only while some deployment is still pending confirmation.
  const rulesRef = useRef(rules);
  rulesRef.current = rules;
  useEffect(() => {
    const timer = setInterval(() => {
      const hasPending = rulesRef.current?.some((r) => r.deployments.some(deploymentStillOpen));
      if (hasPending) load();
    }, 5000);
    return () => clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setFormError(null);
    try {
      if (editing) await api.updateNpt(editing.id, form, editing.updated_at);
      else await api.createNpt(form);
      setShowModal(false);
      setForm(emptyForm);
      await load();
    } catch (err) {
      setFormError(errorMessage(err, "rules.createFailed"));
    } finally {
      setSaving(false);
    }
  }

  function openEditor(rule: Npt | null, copy = false, restored?: NptCreate) {
    setEditing(copy ? null : rule);
    setSession({ restored: !!restored });
    const candidate = restored ?? (rule ? { ...rule, description: copy ? `${rule.description.slice(0, 247)}${t("rules.copySuffix")}` : rule.description } : { ...emptyForm, target_group_ids: groupFilter && groups.some(g => g.id === groupFilter) ? [groupFilter] : [] });
    const available = restored ? {
      ...candidate,
      target_host_ids: candidate.target_host_ids.filter(id => hosts.some(h => h.id === id)),
      target_group_ids: candidate.target_group_ids.filter(id => groups.some(g => g.id === id)),
      policy_hierarchy_group_id: hierarchyGroups.some(g => g.id === candidate.policy_hierarchy_group_id) ? candidate.policy_hierarchy_group_id : null,
    } : candidate;
    setForm(available);
    setFormError(available.target_host_ids.length !== candidate.target_host_ids.length || available.target_group_ids.length !== candidate.target_group_ids.length || available.policy_hierarchy_group_id !== candidate.policy_hierarchy_group_id
      ? t("rules.staleTargets")
      : null);
    setManualInterface(false);
    setReview(null);
    setShowModal(true);
  }

  async function handleConfirm(id: string) {
    setConfirmingId(id);
    try {
      const out = await api.confirmNpt(id);
      await load();
      toast.show(...confirmToast(out, t));
    } catch (err) {
      setError(errorMessage(err, "rules.confirmFailed"));
    } finally {
      setConfirmingId(null);
    }
  }

  // One delete at a time (RV15a N5): a second DELETE of the same rule answered 404 and "Delete failed" after the success.
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const deletingRef = useRef(false);
  async function handleDelete(id: string) {
    if (deletingRef.current) return;
    deletingRef.current = true;
    setDeletingId(id);
    try { await deleteConfirmed(id); } finally { deletingRef.current = false; setDeletingId(null); }
  }

  async function deleteConfirmed(id: string) {
    // A draft that never reached a firewall is only deleted here: the question says so (RV18a, U2).
    const neverRolledOut = (rules?.find((r) => r.id === id)?.deployments.length ?? 1) === 0;
    if (!(await confirmAction(t(neverRolledOut ? "rules.deleteConfirmDraft" : "rules.deleteConfirm"), { danger: true }))) return;
    const description = rules?.find((r) => r.id === id)?.description;
    try { const out = await approval.guard(() => api.deleteNpt(id)); if (out.pending) return; await load(); toast.show(description ? t("rules.deletedNamed", { name: description }) : t("rules.deleted"), "success"); }
    catch (e) { setError(errorMessage(e, "common.deleteFailed")); }
  }

  function toggleTarget(id: string) {
    setForm((f) => ({
      ...f,
      target_host_ids: f.target_host_ids.includes(id)
        ? f.target_host_ids.filter((x) => x !== id)
        : [...f.target_host_ids, id],
    }));
  }

  function secondsLeft(deadline: string): number {
    return Math.max(0, Math.round((new Date(deadline).getTime() - now) / 1000));
  }

  const knownInterfaceOptions = [...interfaceOptions, ...roleOptions];
  const withCurrent = (value: string) => (!value || knownInterfaceOptions.some((opt) => opt.name === value) ? knownInterfaceOptions : [{ name: value, label: value }, ...knownInterfaceOptions]);
  const interfaceSelectOptions = withCurrent(form.interface);
  const trackSelectOptions = withCurrent(form.trackif);
  // A "/" in the merged label means hosts disagree on what this identifier means: the server refuses the push, this says so before.
  const selectedInterfaceLabel = interfaceOptions.find((opt) => opt.name === form.interface)?.label;
  const interfaceMismatch = selectedInterfaceLabel?.includes(" / ") ?? false;
  // The firewall refuses a track interface together with an external prefix (a rule that has both is not valid).
  const trackAndPrefix = !!form.trackif && !!form.destination_net.trim();

  const selectedGroup = groups.find(g => g.id === groupFilter);
  const groupRules = (rules ?? []).filter(rule => !groupFilter || rule.target_group_ids.includes(groupFilter));
  const visibleRules = groupRules.filter(rule => (!ruleFilter || rule.id === ruleFilter) && (!stateFilter || rule.workflow_state === stateFilter) &&
    [rule.description, rule.source_net, rule.destination_net, rule.trackif, rule.interface].join(" ").toLowerCase().includes(search.toLowerCase()));

  return (
    <div>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <SegmentedControl
            label={t("rules.view.label")}
            value={activeTab}
            onChange={setActiveTab}
            options={[{ value: "managed", label: t("rules.managed") }, { value: "live", label: t("nat.liveTab") }]}
          />
          <InfoTip text={t("nat.npt.subtitle")} size={16} />
          {selectedGroup && <span className="text-sm font-medium text-slate-700">{t("rules.groupTitle", { name: selectedGroup.name })}</span>}
        </div>
        {activeTab === "managed" && (
          <div className="flex flex-wrap gap-2">
            <PermissionLock missing={lacksWrite} text={t("nat.npt.lockWrite")}>
              <Button variant="outline" onClick={() => setShowAdopt(true)} disabled={readOnly}>
                <Download size={16} />
                {t("adopt.button")}
              </Button>
            </PermissionLock>
            <PermissionLock missing={lacksWrite} text={t("nat.npt.lockWrite")}>
              <Button disabled={readOnly} onClick={() => openEditor(null)}>
                <Plus size={16} />
                {t("rules.new")}
              </Button>
            </PermissionLock>
          </div>
        )}
      </div>

      {showAdopt && <AdoptObjectsModal kind="npt" hosts={hosts} onClose={() => setShowAdopt(false)} onAdopted={load} />}

      {activeTab === "live" ? (
        <LiveNat kind="npt" />
      ) : (
        <>
      {error && <div className="mb-4"><p role="alert" className="text-sm text-red-600">{error}</p><Button variant="ghost" onClick={load}>{t("rules.retry")}</Button></div>}

      <FilterBar
        className="mb-4"
        search={{ value: search, onChange: setSearch, placeholder: t("rules.searchPlaceholder"), label: t("rules.searchLabel") }}
        filters={[
          { key: "group", label: t("rules.groupFilter"), value: groupFilter, onChange: setGroupFilter, allLabel: t("rules.allGroups"), options: groups.map((g) => ({ value: g.id, label: g.name })) },
          { key: "state", label: t("rules.stateFilter"), value: stateFilter, onChange: setStateFilter, allLabel: t("rules.allStates"), options: workflowStates.map((value) => ({ value, label: t(`workflow.${value}`) })) },
        ]}
        onReset={() => { setSearch(""); setStateFilter(""); setGroupFilter(selectedGroup ? groupFilter : ""); }}
        trailing={rules ? (
          <>
            <StatChip tone="warning" count={groupRules.filter((r) => r.workflow_state === "draft").length} label={t("rules.chip.draft")} />
            <StatChip tone="info" count={groupRules.filter((r) => ["attention", "cleanup", "pending"].includes(r.workflow_state)).length} label={t("rules.chip.review")} />
            <StatChip tone="success" count={groupRules.filter((r) => r.workflow_state === "synced").length} label={t("rules.chip.synced")} />
          </>
        ) : undefined}
      />
      {selectedGroup && <p className="mb-3 text-sm text-slate-500">{t("rules.groupSummary", { members: selectedGroup.host_ids.length, rules: groupRules.length })}<Link href="/groups" className="text-sky-700 underline">{t("rules.manageMembers")}</Link></p>}
      {ruleFilter && <Button variant="ghost" onClick={() => setGroupFilter(groupFilter)}>{selectedGroup ? t("rules.showAllInGroup") : t("rules.showAll")}</Button>}
      <div className="flex flex-col gap-4">
        {rules === null && !error && <Card className="p-6"><Loading>{t("rules.loading")}</Loading></Card>}
        {rules !== null && visibleRules.length === 0 && (
          <EmptyState
            icon={Network}
            title={groupFilter && !selectedGroup ? t("rules.groupGone") : groupRules.length === 0 ? (selectedGroup ? t("rules.groupEmpty") : t("nat.npt.none")) : t("rules.noMatch")}
            action={groupRules.length === 0 && (!groupFilter || selectedGroup)
              ? <PermissionLock missing={lacksWrite} text={t("nat.npt.lockWrite")}><Button disabled={readOnly} onClick={() => openEditor(null)}>{selectedGroup ? t("rules.createFirstForGroup") : t("rules.createFirst")}</Button></PermissionLock>
              : <Button variant="ghost" onClick={() => { setSearch(""); setStateFilter(""); setGroupFilter(selectedGroup ? groupFilter : ""); }}>{t("rules.resetSelection")}</Button>}
          />
        )}
        <fieldset disabled={readOnly} className="contents">
        {visibleRules.map((rule) => {
          const hasPending = rule.deployments.some((d) => d.status === "pending");
          // while a change waits for its confirmation (or a way back failed) the server refuses another push and a delete: the buttons say so instead of failing on a click
          const openChange = rule.deployments.some((d) => ["pending", "revert_failed"].includes(d.status));
          return (
            <Card key={rule.id} className="p-5">
              <div className="flex flex-col items-start justify-between gap-4 sm:flex-row">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="font-medium text-slate-900">{rule.description}</h2>
                    <WorkflowBadge state={rule.workflow_state} />
                    <ApprovalBadge kind="npt" id={rule.id} />
                  </div>
                  <p className="mt-1 text-sm text-slate-500">{rule.interface} · {translation(rule, t)}</p>
                  <p className="mt-2 text-xs text-slate-500">{t("rules.targets", { active: rule.workflow_counts.active_targets, total: rule.workflow_counts.targets })}{rule.workflow_counts.retained > 0 ? t("rules.retainedTargets", { count: rule.workflow_counts.retained }) : ""}{!rule.enabled ? t("rules.disabledSuffix") : ""}</p>
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {rule.policy_hierarchy_group_id && <span className="rounded-full bg-violet-50 px-2.5 py-0.5 text-xs text-violet-800">{t("rules.hierarchyTag", { name: hierarchyGroups.find(g => g.id === rule.policy_hierarchy_group_id)?.name ?? rule.policy_hierarchy_group_id.slice(0, 8) })}</span>}
                    {rule.target_group_ids.map(id => <span key={id} className="rounded-full bg-blue-50 px-2.5 py-0.5 text-xs text-blue-800">{t("rules.groupTag", { name: groups.find(g => g.id === id)?.name ?? id.slice(0, 8) })}</span>)}
                    {rule.target_host_ids.map((id) => (
                      <span key={id} className="rounded-full bg-slate-100 px-2.5 py-0.5 text-xs text-slate-600">
                        {hostsById.get(id)?.name ?? id.slice(0, 8)}
                      </span>
                    ))}
                  </div>
                </div>
                <div className="flex shrink-0 flex-wrap gap-2">
                  <Button variant="outline" onClick={() => openEditor(rule)} disabled={rule.deployments.some(d => ["pending", "revert_failed"].includes(d.status))}><Pencil size={14} />{t("rules.edit")}</Button>
                  <PermissionLock missing={lacksDeploy} text={t("nat.npt.lockDeploy")}>
                    <Button onClick={() => setReview({ rule, mode: "preview" })} disabled={!!lacksDeploy || openChange} aria-describedby={openChange ? `npt-open-${rule.id}` : undefined}><Rocket size={14} />{t("rules.reviewPush")}</Button>
                  </PermissionLock>
                  <Tooltip content={t("rules.historyTitle")}><Button variant="ghost" onClick={() => setReview({ rule, mode: "history" })} aria-label={t("rules.historyTitle")}><History size={14} /></Button></Tooltip>
                  <Tooltip content={t("rules.duplicateTitle")}><Button variant="ghost" onClick={() => openEditor(rule, true)} aria-label={t("rules.duplicateTitle")}><Copy size={14} /></Button></Tooltip>
                  <Button variant="dangerSubtle" onClick={() => handleDelete(rule.id)} loading={deletingId === rule.id} disabled={openChange} aria-describedby={openChange ? `npt-open-${rule.id}` : undefined}>
                    <Trash2 size={14} />
                    {t("rules.delete")}
                  </Button>
                  {openChange && <p id={`npt-open-${rule.id}`} className="basis-full text-xs text-slate-600" data-testid={`npt-open-reason-${rule.id}`}>{t("nat.npt.openFirst")}</p>}
                </div>
              </div>

              {rule.rolled_back_at && !hasPending && (
                <p className="mt-3 rounded-lg bg-flame-50 p-3 text-sm text-flame-800" data-testid="npt-rolled-back">{t("nat.npt.rolledBack", { time: formatDateTime(rule.rolled_back_at, locale) })}</p>
              )}
              {rule.deployments.length > 0 && (
                <div className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-1.5 border-t border-slate-100 pt-3">
                  <p className="text-xs font-medium uppercase tracking-wide text-slate-400">
                    {t("rules.deployResult")}
                  </p>
                  <ul className="flex flex-wrap gap-x-5 gap-y-1.5">
                    {rule.deployments.map((d) => (
                      <DeploymentRow key={d.host_id} deployment={d} secondsLeft={secondsLeft} />
                    ))}
                  </ul>
                  {canConfirm(rule.deployments, now) && (
                    <Button className="ml-auto" variant="secondary" onClick={() => handleConfirm(rule.id)} disabled={confirmingId === rule.id}>
                      <ShieldCheck size={14} />
                      {confirmingId === rule.id ? t("rules.confirming") : t("rules.confirm")}
                    </Button>
                  )}
                  {windowHasRunOut(rule.deployments, now) && <span className="ml-auto text-xs font-medium text-amber-800">{t("rules.windowRanOut")}</span>}
                </div>
              )}
            </Card>
          );
        })}
        </fieldset>
      </div>
        </>
      )}

      <fieldset disabled={readOnly} className="contents">
      {review && <NptReview rule={review.rule} mode={review.mode} onClose={() => setReview(null)} onDeployed={() => { setReview(null); load(); }} onChanged={load} onRestore={snapshot => openEditor(review.rule, false, snapshot)} />}
      {showModal && (
        <Modal title={editing ? t("rules.editDraft") : t("rules.new")} onClose={() => setShowModal(false)}>
          <form onSubmit={handleCreate} className="max-h-[70vh] space-y-4 overflow-y-auto pr-1">
            <FieldGroup label={t("common.description")}>
              <Input
                required
                value={form.description}
                onChange={(e) => setForm({ ...form, description: e.target.value })}
                placeholder={t("nat.npt.descriptionPlaceholder")}
              />
            </FieldGroup>

            <FieldGroup label={t("natReview.field.interface")}>
              {manualInterface || interfaceOptions.length === 0 ? (
                <Input
                  required
                  value={form.interface}
                  onChange={(e) => setForm({ ...form, interface: e.target.value })}
                  placeholder="wan"
                />
              ) : (
                <Select
                  required
                  value={form.interface}
                  onChange={(e) => setForm({ ...form, interface: e.target.value })}
                >
                  {interfaceSelectOptions.map((opt) => (
                    <option key={opt.name} value={opt.name}>
                      {opt.label} ({opt.name})
                    </option>
                  ))}
                </Select>
              )}
              {interfaceOptions.length > 0 && (
                <button
                  type="button"
                  className="mt-1 text-xs text-sky-700 underline"
                  onClick={() => setManualInterface((m) => !m)}
                >
                  {manualInterface ? t("rules.pickFromList") : t("rules.enterManually")}
                </button>
              )}
              {interfaceMismatch && (
                <p className="mt-1 text-xs text-red-600">
                  {t("rules.interfaceMismatch", { label: selectedInterfaceLabel ?? "" })}
                </p>
              )}
              {interfacesError && <p className="mt-1 text-xs text-flame-600">{interfacesError}</p>}
            </FieldGroup>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <FieldGroup label={t("nat.npt.internalPrefix")} hint={t("nat.npt.internalHint")}>
                <Input
                  required
                  value={form.source_net}
                  onChange={(e) => setForm({ ...form, source_net: e.target.value })}
                  placeholder="fd00:1234:5678::/48"
                  spellCheck={false}
                />
              </FieldGroup>
              <FieldGroup label={t("nat.npt.externalPrefix")} hint={t("nat.npt.externalHint")}>
                <Input
                  value={form.destination_net}
                  onChange={(e) => setForm({ ...form, destination_net: e.target.value })}
                  placeholder="2001:db8:abcd::/48"
                  spellCheck={false}
                />
              </FieldGroup>
            </div>
            <FieldGroup label={t("nat.npt.trackInterface")} hint={t("nat.npt.trackHint")}>
              <Select value={form.trackif} onChange={(e) => setForm({ ...form, trackif: e.target.value })}>
                <option value="">{t("nat.npt.trackNone")}</option>
                {trackSelectOptions.map((opt) => (
                  <option key={opt.name} value={opt.name}>
                    {opt.label} ({opt.name})
                  </option>
                ))}
              </Select>
            </FieldGroup>
            {trackAndPrefix && <p role="alert" className="text-sm text-red-600">{t("nat.npt.trackAndPrefix")}</p>}

            <div className="flex flex-wrap gap-4 text-sm">
              <label className="flex items-center gap-2"><input type="checkbox" checked={form.enabled} onChange={e => setForm({ ...form, enabled: e.target.checked })} />{t("rules.active")}</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={form.log} onChange={e => setForm({ ...form, log: e.target.checked })} />{t("fields.log")}</label>
            </div>
            <FieldGroup label={t("rules.deviceGroups")}>
              <div className="space-y-2 rounded-lg border border-slate-200 p-3">
                {groups.length === 0 && <p className="text-sm text-slate-500">{t("rules.createGroupsHint")}</p>}
                {groups.map(group => <label key={group.id} className="flex items-center gap-2 text-sm"><input type="checkbox" checked={form.target_group_ids.includes(group.id)} onChange={() => setForm(f => ({ ...f, target_group_ids: f.target_group_ids.includes(group.id) ? f.target_group_ids.filter(id => id !== group.id) : [...f.target_group_ids, group.id] }))} />{t("rules.groupHosts", { name: group.name, count: group.host_ids.length })}</label>)}
              </div>
            </FieldGroup>
            <FieldGroup label={t("rules.hierarchyOptional")} hint={t("nat.hierarchyHint")}>
              <Select value={form.policy_hierarchy_group_id ?? ""} onChange={e => setForm({...form, policy_hierarchy_group_id: e.target.value || null})}>
                <option value="">{t("rules.noInheritance")}</option>
                {hierarchyGroups.map(group => <option key={group.id} value={group.id}>{t("rules.andSubgroups", { name: group.name })}</option>)}
              </Select>
            </FieldGroup>
            <FieldGroup label={t("rules.additionalTargets")}>
              <div className="space-y-1.5 rounded-lg border border-slate-200 p-3">
                {hosts.length === 0 && <p className="text-sm text-slate-400">{t("rules.noHosts")}</p>}
                {hosts.map((host) => {
                  const coveringGroups = groups.filter(
                    (g) => form.target_group_ids.includes(g.id) && g.host_ids.includes(host.id)
                  );
                  return (
                    <label key={host.id} className="flex items-center gap-2 text-sm text-slate-700">
                      <input
                        type="checkbox"
                        checked={form.target_host_ids.includes(host.id)}
                        onChange={() => toggleTarget(host.id)}
                      />
                      {host.name}
                      {coveringGroups.length > 0 && (
                        <span className="text-xs text-slate-400">
                          {t("rules.coveredBy", { groups: coveringGroups.map((g) => g.name).join(", ") })}
                        </span>
                      )}
                    </label>
                  );
                })}
              </div>
            </FieldGroup>

            {formError && <p className="text-sm text-red-600">{formError}</p>}
            <div className="flex justify-end gap-2 pt-2">
              <Button type="button" variant="ghost" onClick={() => setShowModal(false)}>
                {t("common.cancel")}
              </Button>
              <Button type="submit" disabled={saving || trackAndPrefix || (!!editing && !session?.restored && !dirty)} loading={saving}>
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

function DeploymentRow({
  deployment,
  secondsLeft,
}: {
  deployment: DeploymentResult;
  secondsLeft: (deadline: string) => number;
}) {
  const { t, ts } = useLanguage();
  const d = deployment;
  return (
    <li className="flex items-center gap-2 text-sm">
      <DeploymentIcon status={d.status} />
      <span className="font-medium text-slate-700">{d.host_name}</span>
      {d.status === "pending" && d.revert_deadline && (
        <span className="text-flame-600">
          {t("rules.expiresIn", { seconds: secondsLeft(d.revert_deadline) })}
        </span>
      )}
      {d.status === "reverted" && (
        <span className="text-slate-400">{t("rules.revertedNote")}</span>
      )}
      {d.status === "revert_failed" && (
        <span className="text-red-600">{t("rules.revertFailed", { message: ts(d.message ?? "") })}</span>
      )}
      {(d.status === "error" || d.status === "success" || d.status === "pending") && d.message && (
        <span className="text-slate-400">— {ts(d.message ?? "")}</span>
      )}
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
