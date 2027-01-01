"use client";

import { useOnConfirmationsChanged } from "@/lib/pendingConfirmations";
import { AllowAllWarning } from "@/components/AllowAllWarning";
import { useDirty } from "@/lib/useDirty";
import { useConfirm } from "@/components/ui/Confirm";
import { ApprovalBadge, useApproval } from "@/components/ApprovalRequestDialog";
import { icmp6Conflict, protocolSelect } from "@/lib/protocols";
import { Tooltip, InfoTip } from "@/components/ui/Tooltip";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { WorkflowBadge, workflowStates } from "@/components/WorkflowBadge";
import { RuleReview } from "@/components/RuleReview";
import { ActionBadge, DeploymentIcon } from "@/components/RuleBits";
import { RulesTable, SortState } from "@/components/RulesTable";
import { BulkDeployModal } from "@/components/BulkDeployModal";
import { LifecycleBadges } from "@/components/RuleLifecycleBits";
import { LifecycleEditorSection, RuleLifecycleDialog } from "@/components/RuleLifecyclePanel";
import { RuleLifecycleReport } from "@/components/RuleLifecycleReport";

import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { EmptyState } from "@/components/ui/EmptyState";
import { FieldGroup, Input, Select } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { AreaNav } from "@/components/AreaNav";
import { areaViewOf } from "@/lib/subpages";
import { FilterBar } from "@/components/ui/FilterBar";
import { PageHeader } from "@/components/ui/PageHeader";
import { SegmentedControl } from "@/components/ui/SegmentedControl";
import { StatChip } from "@/components/ui/StatChip";
import { useBreakpoint } from "@/lib/useBreakpoint";
import { useToast } from "@/components/ui/Toast";
import { useRolledBackToast } from "@/lib/useRolledBackToast";
import { LiveRulesDrift } from "@/components/LiveRulesDrift";
import { AdoptRulesModal } from "@/components/AdoptRulesModal";
import { CategoryPicker } from "@/components/CategoryPicker";
import { CategoryTags } from "@/components/CategoryTags";
import { categoryIdsOf, categoryIdsOfSnapshot } from "@/lib/categoryAssign";
import { useCategories } from "@/lib/useCategories";
import { HostLocalRules } from "@/components/HostLocalRules";
import { useReadOnlyFor } from "@/lib/useReadOnly";
import { useCan } from "@/lib/usePermissions";
import { draftIsEmpty, EMPTY_DRAFT, LifecycleDraft, matchesLifecycleFilter, runRecertify, saveLifecycleDraft, useRuleLifecycle, withoutLifecycle } from "@/lib/ruleLifecycle";
import { RuleDeleteDialog, RuleDeleteChoice } from "@/components/RuleDeleteDialog";
import { BulkDeleteRulesDialog } from "@/components/BulkDeleteRulesDialog";
import { confirmWithFinding, riskyHosts, withManagementAck } from "@/lib/managementAck";
import { CURSOR_CLASS, moveCursor, SHORTCUTS, useRuleShortcuts, type ShortcutAction } from "@/lib/ruleShortcuts";
import { copyDescription, isRuleLocked, ruleToCreate, runPerRule, type BulkOutcome } from "@/lib/ruleBulk";
import {
  api,
  BULK_RULE_LIMIT,
  AliasOption,
  ApiError,
  DeploymentResult,
  DeviceGroup,
  Host,
  InterfaceOption,
  Rule,
  RuleUsage,
  RuleAction,
  RuleCreate,
  RuleDirection,
  RuleLifecycle,
  LifecycleFilter,
} from "@/lib/api";
import { useInterfaceRoleOptions } from "@/lib/useInterfaceRoleOptions";
import { deploymentStillOpen } from "@/lib/deployOutcome";
import {
  CalendarCheck,
  Download,
  Keyboard,
  Power,
  Plus,
  Pencil,
  History,
  Copy,
  CalendarClock,
  ChevronLeft,
  ChevronRight,
  Rocket,
  Shield,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { Suspense, useEffect, useMemo, useRef, useState } from "react";
import { streamHostLookups } from "@/lib/hostLookups";
import { useLanguage } from "@/components/LanguageProvider";
import { wordText } from "@/lib/reviewValue";

import { Loading } from "@/components/ui/Loading";
import { Spinner } from "@/components/ui/Spinner";
import { WriteLock, WriteLockNote } from "@/components/ui/WriteLock";
import { FormError } from "@/components/ui/FormError";
import { canConfirm, confirmToast, windowHasRunOut } from "@/lib/deployWindow";
import { useGuardedChangeNav } from "@/lib/guardedChangeNav";
import { GuardedRemoveButton, GuardedRemoveDialog, guardedRemoveHosts, useMayGuardRemove } from "@/components/guarded-change/GuardedRemove";
interface ComboOption {
  value: string;
  label: string;
}

// OPNsense's port fields only ever accept a raw number/range or an alias
// name — there's no live API exposing well-known service names the way
// interfaces/protocols/aliases are exposed, so suggesting these by name
// while always inserting the numeric port keeps every suggestion valid
// regardless of what the target firewall's own /etc/services contains.
const WELL_KNOWN_PORTS: ComboOption[] = [
  { value: "80", label: "http" },
  { value: "443", label: "https" },
  { value: "22", label: "ssh" },
  { value: "21", label: "ftp" },
  { value: "20", label: "ftp-data" },
  { value: "23", label: "telnet" },
  { value: "25", label: "smtp" },
  { value: "465", label: "smtps" },
  { value: "587", label: "submission (smtp)" },
  { value: "110", label: "pop3" },
  { value: "995", label: "pop3s" },
  { value: "143", label: "imap" },
  { value: "993", label: "imaps" },
  { value: "53", label: "dns" },
  { value: "123", label: "ntp" },
  { value: "161", label: "snmp" },
  { value: "162", label: "snmptrap" },
  { value: "389", label: "ldap" },
  { value: "636", label: "ldaps" },
  { value: "3306", label: "mysql" },
  { value: "5432", label: "postgresql" },
  { value: "3389", label: "rdp" },
  { value: "445", label: "smb / microsoft-ds" },
  { value: "139", label: "netbios-ssn" },
  { value: "5060", label: "sip" },
  { value: "514", label: "syslog" },
  { value: "69", label: "tftp" },
  { value: "8080", label: "http-alt" },
  { value: "8443", label: "https-alt" },
  { value: "2049", label: "nfs" },
  { value: "6379", label: "redis" },
  { value: "27017", label: "mongodb" },
  { value: "9200", label: "elasticsearch" },
];

/** Rows per page of the list. Equal to the bulk limit: the header checkbox of a page selects a set that can be rolled out as it is. */
const RULE_PAGE_SIZE = BULK_RULE_LIMIT;

const emptyForm: RuleCreate = {
  description: "",
  interface: "lan",
  direction: "in",
  ipprotocol: "inet",
  protocol: "tcp",
  action: "pass",
  // Source and destination are chosen, never preset: "any" to "any" must be a decision (1.48 S3).
  source_net: "",
  source_port: null,
  destination_net: "",
  destination_port: null,
  enabled: true,
  log: false,
  placement: "end",
  target_host_ids: [],
  target_group_ids: [],
  category_ids: null,
};

export default function RulesPage() {
  const { t } = useLanguage();
  return <Suspense fallback={<Loading>{t("rules.loading")}</Loading>}><RulesContent /></Suspense>;
}

function RulesContent() {
  const readOnly = useReadOnlyFor("policy.write");
  const toast = useToast();
  const { t, errorMessage, locale } = useLanguage();
  const confirmAction = useConfirm();
  const approval = useApproval();
  const guarded_change = useGuardedChangeNav();   // "remove guarded" only while Guarded Change is switched on (Settings)
  const mayGuardRemove = useMayGuardRemove();
  const [guardedRule, setGuardedRule] = useState<Rule | null>(null);
  const router = useRouter();
  const params = useSearchParams();
  const groupFilter = params.get("group") ?? "";
  const ruleFilter = params.get("rule") ?? "";
  const [stateFilter, setStateFilter] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("");
  const categories = useCategories();
  const autoOpened = useRef("");
  const [rules, setRules] = useState<Rule[] | null>(null);
  const [hosts, setHosts] = useState<Host[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [showModal, setShowModal] = useState(false);
  const [showAdopt, setShowAdopt] = useState(false);
  const [adoptHostId, setAdoptHostId] = useState<string | undefined>(undefined);
  const [adoptReload, setAdoptReload] = useState(0);
  const [form, setForm] = useState<RuleCreate>(emptyForm);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [editing, setEditing] = useState<Rule | null>(null);
  // One editor session per opening: editing an existing item, "Save" stays grey until the form differs from what the editor opened with.
  // A restored older revision opens different from the stored item, so it is savable at once.
  const [session, setSession] = useState<{ restored: boolean } | null>(null);
  const dirty = useDirty(form, session);
  const [groups, setGroups] = useState<DeviceGroup[]>([]);
  const [review, setReview] = useState<{ rule: Rule; mode: "preview" | "history" } | null>(null);
  const [deleting, setDeleting] = useState<Rule | null>(null);
  // Rules whose delete is on its way to the firewalls (it takes several seconds): the list shows "Removing ..." until the answer is in and the list is reloaded.
  const [removing, setRemoving] = useState<string[]>([]);
  const [search, setSearch] = useState("");
  const [confirmingId, setConfirmingId] = useState<string | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [showBulk, setShowBulk] = useState(false);
  const [bulkDeleting, setBulkDeleting] = useState<Rule[] | null>(null);
  const [view, setViewState] = useState<"table" | "cards">("table");
  // On a phone the table is shown as cards by the table itself; the old card layout (a wide card per rule) is only offered on larger screens.
  const phoneScreen = useBreakpoint() === "phone";
  const effectiveView = phoneScreen ? "table" : view;
  const [usageList, setUsageList] = useState<RuleUsage[]>([]);
  const [usageFilter, setUsageFilter] = useState("");
  const [sort, setSort] = useState<SortState>({ key: "description", dir: "asc" });
  const [bulkConfirming, setBulkConfirming] = useState(false);
  const [cursorId, setCursorId] = useState<string | null>(null);
  const [showKeys, setShowKeys] = useState(false);
  const [bulkWorking, setBulkWorking] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  // The list is shown page by page (1.48: with 1,000 rules the page built 64,000 elements and re-rendered them every second). `key` is the selection the page number
  // belongs to: another search, filter or order starts at page 1 again.
  const [pageState, setPageState] = useState({ key: "", page: 0 });
  const listTop = useRef<HTMLDivElement>(null);
  // The interface, alias and protocol choices are only read once an editor has been opened (they ask every firewall).
  const [lookupsWanted, setLookupsWanted] = useState(false);
  // which of the three pages this is (/rules, /rules/live, /rules/lifecycle)
  const rulesPage = areaViewOf("rules", usePathname()) as "managed" | "live" | "lifecycle";
  // R22: the rule lifecycle. `lifecycleCfg` is null while the feature is off (the default): then none of the pieces below exists.
  const lifecycleCfg = useRuleLifecycle();
  const mayRecertify = useCan("policy.recertify");
  const canWrite = useCan("policy.write");
  const canDeploy = useCan("policy.deploy");
  const tab = rulesPage === "lifecycle" && !lifecycleCfg ? "managed" : rulesPage;
  const [lifecycleFilter, setLifecycleFilter] = useState<LifecycleFilter | "">("");
  const [lifecycleRule, setLifecycleRule] = useState<Rule | null>(null);
  const [newLifecycle, setNewLifecycle] = useState<LifecycleDraft>(EMPTY_DRAFT);
  const lifecyclePending = useRef<(() => Promise<boolean>) | null>(null);      // the open editor's unsaved lifecycle fields: stored together with the rule (set by the panel)
  const [lifecycleDirty, setLifecycleDirty] = useState(false);                  // the same, as a flag: the rule's Save is also worth pressing when only the lifecycle was typed
  const [lifecycleSeed, setLifecycleSeed] = useState<LifecycleDraft | null>(null);
  const [interfaceOptions, setInterfaceOptions] = useState<InterfaceOption[]>([]);
  const roleOptions = useInterfaceRoleOptions();
  const [interfacesError, setInterfacesError] = useState<string | null>(null);
  const [manualInterface, setManualInterface] = useState(false);
  const [placementTouched, setPlacementTouched] = useState(false);
  const [aliasOptions, setAliasOptions] = useState<AliasOption[]>([]);
  const [protocolOptions, setProtocolOptions] = useState<InterfaceOption[]>([]);

  function setGroupFilter(id: string) {
    setSearch(""); setStateFilter("");
    const query = new URLSearchParams();
    if (id) query.set("group", id);
    router.push(`/rules${query.size ? `?${query.toString()}` : ""}`);
  }

  useEffect(() => {
    const key = params.toString();
    if (rules !== null && params.get("new") === "1" && key !== autoOpened.current && (!groupFilter || groups.some(g => g.id === groupFilter))) {
      autoOpened.current = key;
      openEditor(null);
      const query = new URLSearchParams(params.toString());
      query.delete("new");
      router.replace(`/rules${query.size ? `?${query.toString()}` : ""}`, { scroll: false });
    }
  }, [params, rules, groups, groupFilter]);

  const hostsById = useMemo(() => new Map(hosts.map((h) => [h.id, h])), [hosts]);

  // Loads can overlap (poll, confirm, bulk actions). Only the newest one may write the state: an older answer arriving late
  // would show rules as "pending" again and could make the rollback notice fire twice.
  const loadSeq = useRef(0);
  useOnConfirmationsChanged(() => load());

  async function load() {
    const seq = ++loadSeq.current;
    try {
      const [ruleList, hostList, groupList] = await Promise.all([api.listRules(), api.listHosts(), api.listGroups()]);
      if (seq !== loadSeq.current) return;
      setGroups(groupList);
      setNow(Date.now());
      setRules(ruleList);
      setHosts(hostList);
      setError(null);
    } catch (e) {
      setError(errorMessage(e, "rules.loadFailed"));
    }
    // Usage is a nice-to-have column: if it cannot be read the table simply shows no data.
    api.ruleUsage().then(setUsageList).catch(() => setUsageList([]));
  }

  useEffect(() => {
    load();
  }, []);

  // The chosen view (table or cards) is remembered in this browser.
  useEffect(() => {
    try { const saved = localStorage.getItem("opnexus-rules-view"); if (saved === "table" || saved === "cards") setViewState(saved); } catch {}
  }, []);
  function setView(value: "table" | "cards") {
    setViewState(value);
    try { localStorage.setItem("opnexus-rules-view", value); } catch {}
  }

  // Interface dropdown options, merged live across every enabled host so
  // rules that target more than one host still get a sensible list (in an
  // HA pair the interface names are normally identical anyway). Keyed off
  // the host-id set rather than re-run on every load(), since load() also
  // polls every 5s while a deployment is pending and this hits each
  // firewall's own API.
  const hostsRef = useRef(hosts);
  hostsRef.current = hosts;
  const enabledHostIdsKey = useMemo(
    () => hosts.filter((h) => h.enabled).map((h) => h.id).sort().join(","),
    [hosts]
  );
  useEffect(() => {
    if (!lookupsWanted) return;
    if (!enabledHostIdsKey) {
      setInterfaceOptions([]);
      setInterfacesError(null);
      setAliasOptions([]);
      setProtocolOptions([]);
      return;
    }
    // RV27: the choices are built from the firewalls that answered, as each one answers; an unreachable one only adds the note below the field.
    const ids = enabledHostIdsKey.split(",");
    return streamHostLookups(ids, { aliases: true, protocols: true }, (state) => {
      setInterfaceOptions(state.interfaces);
      setInterfacesError(state.failedHostIds.length > 0 ? t("rules.interfacesUnavailable", { hosts: state.failedHostIds.map((id) => hostsRef.current.find((h) => h.id === id)?.name ?? id).join(", ") }) : null);
      setAliasOptions(state.aliases);
      setProtocolOptions(state.protocols);
    });
  }, [lookupsWanted, enabledHostIdsKey, t]);

  // Live countdown display, ticking independently of the network poll below. Only while something waits for a confirmation: nothing else on the page reads the clock.
  const counting = rules?.some((r) => r.deployments.some(deploymentStillOpen)) ?? false;
  useEffect(() => {
    if (!counting) return;
    setNow(Date.now());
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [counting]);

  // One stable interval for the page's lifetime; only actually re-fetches
  // while some deployment is still pending confirmation, via a ref so this
  // doesn't need to be torn down/recreated as `rules` changes.
  const rulesRef = useRef(rules);
  rulesRef.current = rules;
  useEffect(() => {
    const t = setInterval(() => {
      const hasPending = rulesRef.current?.some((r) => r.deployments.some(deploymentStillOpen));
      if (hasPending) load();
    }, 5000);
    return () => clearInterval(t);
  }, []);

  // A rule that was waiting for confirmation and is gone from "pending" without a confirmation has been rolled back by the server (one toast, shared with the NAT, alias and category pages).
  useRolledBackToast(rules, (rule) => rule.description);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setFormError(null);
    try {
      if (editing) {
        // Typed lifecycle fields belong to the same "Save": they are stored first (their own version mark), and the rule is not touched when they cannot be stored.
        if (lifecyclePending.current && !(await lifecyclePending.current())) { setFormError(t("ruleLifecycle.editor.notSavedWithDraft")); return; }
        if (dirty || session?.restored) await api.updateRule(editing.id, form, editing.updated_at);        // only the lifecycle typed: nothing of the rule to store
      } else {
        const created = await api.createRule(form);
        if (lifecycleCfg && !draftIsEmpty(newLifecycle)) {
          // Two requests (B9): the rule first, then its lifecycle. When the second one fails the rule stays; the editor goes on with the created rule and says so.
          let stored: RuleLifecycle | null = null;
          try {
            await saveLifecycleDraft(created.id, newLifecycle, null, { write: canWrite, deploy: canDeploy }, (lc) => { stored = lc; });
          } catch (lifecycleError) {
            await load();
            setLifecycleSeed(newLifecycle);
            setEditing({ ...created, lifecycle: stored });
            setFormError(t("ruleLifecycle.editor.createdButFailed", { reason: errorMessage(lifecycleError, "ruleLifecycle.saveFailed") }));
            return;
          }
        }
      }
      setShowModal(false);
      setForm(emptyForm);
      await load();
    } catch (err) {
      setFormError(errorMessage(err, "rules.createFailed"));
    } finally {
      setSaving(false);
    }
  }

  function openEditor(rule: Rule | null, copy = false, restored?: RuleCreate) {
    setEditing(copy ? null : rule);
    setNewLifecycle(EMPTY_DRAFT);       // a copy does not take over owner, ticket or expiry (B3)
    setLifecycleSeed(null);
    setSession({ restored: !!restored });
    setLookupsWanted(true);
    // The lifecycle is only ever written through its own routes: it never travels with the rule's draft.
    const candidate: RuleCreate = restored ? { ...restored, category_ids: categoryIdsOfSnapshot(restored) } : (rule ? { ...withoutLifecycle(rule), category_ids: categoryIdsOf(rule), description: copy ? `${rule.description.slice(0, 247)}${t("rules.copySuffix")}` : rule.description } : { ...emptyForm, target_group_ids: groupFilter && groups.some(g => g.id === groupFilter) ? [groupFilter] : [] });
    const available = restored ? {
      ...candidate,
      target_host_ids: candidate.target_host_ids.filter(id => hosts.some(h => h.id === id)),
      target_group_ids: candidate.target_group_ids.filter(id => groups.some(g => g.id === id)),
    } : candidate;
    setForm(available);
    setFormError(available.target_host_ids.length !== candidate.target_host_ids.length || available.target_group_ids.length !== candidate.target_group_ids.length
      ? t("rules.staleTargets")
      : null);
    setManualInterface(false);
    setPlacementTouched(false);
    setReview(null);
    setShowModal(true);
  }

  // Opened from the order view: the rule list may not know a rule that was just taken over, so read it fresh.
  async function editRuleById(id: string) {
    try {
      const list = await api.listRules();
      setRules(list);
      const rule = list.find((r) => r.id === id);
      if (rule) openEditor(rule);
    } catch (e) {
      setError(errorMessage(e, "rules.loadFailed"));
    }
  }

  async function handleConfirm(id: string) {
    setConfirmingId(id);
    try {
      const out = await api.confirmRule(id);
      await load();
      toast.show(...confirmToast(out, t));
    } catch (err) {
      setError(errorMessage(err, "rules.confirmFailed"));
    } finally {
      setConfirmingId(null);
    }
  }

  function toggleSelected(id: string) {
    setSelected((current) => { const next = new Set(current); if (next.has(id)) next.delete(id); else next.add(id); return next; });
  }

  async function handleBulkConfirm(ids: string[]) {
    setBulkConfirming(true);
    try {
      const done = await api.bulkConfirmRules(ids);
      await load();
      const skipped = done.results.filter((r) => r.status !== "deployed").length;
      if (skipped > 0) toast.show(t("rules.bulk.confirmedSome", { ok: done.results.length - skipped, skipped }), "danger", 10000);   // 200 also for a window that ran out
      else toast.show(t("rules.bulk.confirmedAll", { count: done.confirmed }), "success");
    } catch (err) {
      setError(errorMessage(err, "rules.confirmFailed"));
    } finally {
      setBulkConfirming(false);
    }
  }

  async function handleDelete(id: string) {
    if (removing.includes(id) || deletingIds.current.has(id)) return;
    const rule = rules?.find((r) => r.id === id);
    // A rule that sits on firewalls: ask what happens to it THERE (stop managing and keep it, or delete it everywhere), the safe answer first (U1).
    if (rule && rule.deployments.length > 0) { setDeleting(rule); return; }
    await performDelete(id, "everywhere");
  }

  // One delete per rule at a time (RV15a N5): a second DELETE answered 404 and "Delete failed" after the success.
  const deletingIds = useRef(new Set<string>());
  async function performDelete(id: string, choice: RuleDeleteChoice) {
    if (deletingIds.current.has(id)) return;
    deletingIds.current.add(id);
    try { await performDeleteChoice(id, choice); } finally { deletingIds.current.delete(id); }
  }

  async function performDeleteChoice(id: string, choice: RuleDeleteChoice) {
    const description = rules?.find((r) => r.id === id)?.description;
    let acknowledged = false;
    if (choice === "keep") {
      // Nothing is sent to a firewall: no question about the way to the firewall either.
      try {
        const out = await approval.guard(() => api.deleteRule(id, false, true));
        if (out.pending) return;
        await load(); toast.show(description ? t("rules.deletedKept", { name: description }) : t("rules.deleted"), "success");
      } catch (e) { setError(errorMessage(e, "common.deleteFailed")); }
      return;
    }
    // The dialog was the question: a second one only when the check says deleting would cut the way in (R12b-1); the server's 409 stays the safety net.
    const hasDialog = (rules?.find((r) => r.id === id)?.deployments.length ?? 0) > 0;
    if (hasDialog) {
      const hosts = await riskyHosts(() => api.ruleManagementCheck(id, "delete"), true);
      if (hosts && !(await confirmAction(`${t("rules.deleteDialog.everywhereHint")}\n\n${t("rules.management.askRemoval", { hosts })}`, { danger: true }))) return;
      acknowledged = !!hosts;
    } else {
      const ask = await confirmWithFinding({ check: () => api.ruleManagementCheck(id, "delete"), plain: t("rules.deleteConfirmDraft"), risky: (hosts) => t("rules.management.askRemoval", { hosts }), confirm: confirmAction, strict: true, danger: true });
      if (!ask.proceed) return;
      acknowledged = ask.acknowledged;
    }
    // A draft that never reached a firewall has nothing to remove there: no "Removing from the firewalls" line for it (RV18a, U2).
    if (hasDialog) setRemoving((ids) => [...ids, id]);
    try {
      const out = await approval.guard(() => withManagementAck((ack) => api.deleteRule(id, ack || acknowledged), (hosts) => confirmAction(t("rules.management.askAnyway", { hosts }), { danger: true })));
      if (out.pending) return;
      const done = out.value;
      if (done.declined) return;
      await load(); toast.show(description ? t("rules.deletedNamed", { name: description }) : t("rules.deleted"), "success");
    }
    catch (e) { setError(errorMessage(e, "common.deleteFailed")); }
    finally { setRemoving((ids) => ids.filter((x) => x !== id)); }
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
  const interfaceSelectOptions = knownInterfaceOptions.some((opt) => opt.name === form.interface)
    ? knownInterfaceOptions
    : form.interface
      ? [{ name: form.interface, label: form.interface }, ...knownInterfaceOptions]
      : knownInterfaceOptions;
  // A "/" in the merged label means hosts disagreed on what this identifier
  // means — e.g. "opt6" is "Guest" on one firewall and "Dummy01" on
  // another. The backend rejects the push in that case; this just
  // surfaces it before the user gets that far.
  const selectedInterfaceLabel = interfaceOptions.find((opt) => opt.name === form.interface)?.label;
  const interfaceMismatch = selectedInterfaceLabel?.includes(" / ") ?? false;

  const { options: protocolSelectOptions, value: protocolSelectValue } = protocolSelect(protocolOptions, form.protocol, form.ipprotocol);
  const icmp6Wrong = icmp6Conflict(form.protocol, form.ipprotocol);

  const portAliasOptions = aliasOptions.filter((a) => a.type === "port");
  const netComboOptions: ComboOption[] = [
    { value: "any", label: t("rules.anyAddress") },
    ...aliasOptions.map((a) => ({ value: a.name, label: a.description ? `${a.description} (${a.type})` : a.type })),
  ];
  const portComboOptions: ComboOption[] = [
    ...WELL_KNOWN_PORTS,
    ...portAliasOptions.map((a) => ({ value: a.name, label: a.description || a.type })),
  ];

  const selectedGroup = groups.find(g => g.id === groupFilter);
  const groupRules = (rules ?? []).filter(rule => !groupFilter || rule.target_group_ids.includes(groupFilter));
  const visibleRules = groupRules.filter(rule => (!ruleFilter || rule.id === ruleFilter) && (!stateFilter || rule.workflow_state === stateFilter) && (!categoryFilter || (rule.category_ids ?? []).includes(categoryFilter)) &&
    [rule.description, rule.source_net, rule.source_port, rule.destination_net, rule.destination_port, rule.interface, rule.protocol].join(" ").toLowerCase().includes(search.toLowerCase()));
  const usageById = new Map(usageList.map((u) => [u.rule_id, u]));
  const stateOf = (rule: Rule) => usageById.get(rule.id)?.state ?? "unknown";
  const filteredByUsage = usageFilter ? visibleRules.filter((rule) => stateOf(rule) === usageFilter) : visibleRules;
  // R22: the chips "review due" / "expires soon" / "problem" narrow the list like a filter would (the fourth filter does not fit the bar, B9).
  const filteredRules = lifecycleCfg && lifecycleFilter ? filteredByUsage.filter((rule) => matchesLifecycleFilter(rule.lifecycle, lifecycleFilter, lifecycleCfg)) : filteredByUsage;
  const lifecycleCount = (f: LifecycleFilter) => (lifecycleCfg ? groupRules.filter((rule) => matchesLifecycleFilter(rule.lifecycle, f, lifecycleCfg)).length : 0);
  const sortValue = (rule: Rule): string | number => {
    switch (sort.key) {
      case "action": return rule.action;
      case "source": return `${rule.source_net}:${rule.source_port ?? ""}`;
      case "destination": return `${rule.destination_net}:${rule.destination_port ?? ""}`;
      case "state": return rule.workflow_state;
      case "lastHit": return usageById.get(rule.id)?.last_hit_at ? new Date(usageById.get(rule.id)!.last_hit_at!).getTime() : -1;
      default: return rule.description.toLowerCase();
    }
  };
  const shownRules = effectiveView === "table"
    ? [...filteredRules].sort((a, b) => {
        const x = sortValue(a), y = sortValue(b);
        const order = typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true });
        return sort.dir === "asc" ? order : -order;
      })
    : filteredRules;
  const listKey = JSON.stringify([search, stateFilter, categoryFilter, usageFilter, lifecycleFilter, groupFilter, ruleFilter, sort.key, sort.dir]);
  const pageCount = Math.max(1, Math.ceil(shownRules.length / RULE_PAGE_SIZE));
  // Set while rendering (not in an effect): the list is never drawn with the page number of another selection.
  if (pageState.key !== listKey) setPageState({ key: listKey, page: 0 });
  const page = Math.min(pageState.key === listKey ? pageState.page : 0, pageCount - 1);
  const pageRules = shownRules.slice(page * RULE_PAGE_SIZE, (page + 1) * RULE_PAGE_SIZE);
  function showPage(next: number) {
    setPageState({ key: listKey, page: next });
    setCursorId(null);   // the keys act on the rule under the cursor: it must be on screen
    listTop.current?.scrollIntoView?.({ block: "start" });
  }
  // Only what matches the search and the filters can be selected for a bulk action (other pages of the same list included): nothing hidden by a filter is deployed by accident.
  const selectedRules = shownRules.filter((rule) => selected.has(rule.id));
  const allShownSelected = shownRules.length > 0 && selectedRules.length === shownRules.length;
  const allPageSelected = pageRules.length > 0 && pageRules.every((r) => selected.has(r.id));
  // Only a rule whose confirmation window is still running can be confirmed: one whose window has run out is taken back within seconds (RV19), so it is not counted here.
  const pendingRuleIds = shownRules.filter((rule) => canConfirm(rule.deployments, now)).map((rule) => rule.id);

  // Keyboard (R15): the cursor stands on one shown rule; j/k move it, x selects, e/c/d act on it. Nothing here deploys anything:
  // "d" and the bulk buttons only change the draft, deploying stays the explicit review and confirm step.
  const cursorRule = shownRules.find((r) => r.id === cursorId) ?? null;
  const cursorPage = cursorRule ? Math.floor(shownRules.indexOf(cursorRule) / RULE_PAGE_SIZE) : null;
  useEffect(() => {
    if (cursorId && !cursorRule) setCursorId(null);   // filtered away or deleted
  }, [cursorId, cursorRule]);
  // The page follows the cursor: j/k past the last row, a new order, or a rule that moved.
  useEffect(() => {
    if (cursorPage !== null && cursorPage !== page) setPageState({ key: listKey, page: cursorPage });
  }, [cursorPage, page, listKey]);
  useEffect(() => {
    if (cursorId) document.querySelector(`[data-row-id="${cursorId}"]`)?.scrollIntoView?.({ block: "nearest" });
  }, [cursorId, page]);

  // "d" again before the list has been read anew would act on the version and state of the rule from before the first press: one at a time.
  const switching = useRef(false);
  async function setEnabledOf(rule: Rule, enabled: boolean) {
    if (isRuleLocked(rule)) { toast.show(t("rules.keys.locked", { name: rule.description }), "info"); return; }
    if (switching.current) return;
    switching.current = true;
    try {
      await api.updateRule(rule.id, ruleToCreate(rule, { enabled }), rule.updated_at);
      await load();
      toast.show(t(enabled ? "rules.keys.enabled" : "rules.keys.disabled", { name: rule.description }), "success");
    } catch (err) {
      setError(errorMessage(err, "rules.createFailed"));
    } finally {
      switching.current = false;
    }
  }

  function handleShortcut(action: ShortcutAction) {
    const write = !readOnly && cursorRule;
    switch (action) {
      case "next":
      // Without a cursor the keys start on the page that is shown, not on the first one.
      case "prev": setCursorId(moveCursor((cursorRule ? shownRules : pageRules).map((r) => r.id), cursorRule?.id ?? null, action)); break;
      case "search": Array.from(document.querySelectorAll("input")).find((el) => el.getAttribute("aria-label") === t("rules.searchLabel"))?.focus(); break;
      case "help": setShowKeys(true); break;
      case "select": if (write) toggleSelected(cursorRule.id); break;
      case "edit": if (write && !isRuleLocked(cursorRule)) openEditor(cursorRule); else if (write) toast.show(t("rules.keys.locked", { name: cursorRule.description }), "info"); break;
      case "clone": if (write) openEditor(cursorRule, true); break;
      case "toggle": if (write) void setEnabledOf(cursorRule, !cursorRule.enabled); break;
    }
  }
  useRuleShortcuts(handleShortcut, cursorRule !== null, tab === "managed");

  function reportBulk(outcome: BulkOutcome, doneKey: string) {
    const names = (list: Rule[]) => list.slice(0, 5).map((r) => r.description).join(", ") + (list.length > 5 ? " …" : "");
    if (outcome.done.length > 0) toast.show(t(doneKey, { count: outcome.done.length }), "success");
    if (outcome.skipped.length > 0) toast.show(t("rules.bulk.skippedLocked", { count: outcome.skipped.length, names: names(outcome.skipped) }), "info", 12000);
    if (outcome.failed.length > 0) setError(t("rules.bulk.failedSome", { count: outcome.failed.length, names: names(outcome.failed.map((f) => f.rule)), reason: errorMessage(outcome.failed[0].error, "rules.createFailed") }));
  }

  // One call per rule, one after the other: every rule goes through the same single-rule call (own checks, own draft revision).
  async function bulkSetEnabled(enabled: boolean) {
    const targets = selectedRules.filter((r) => r.enabled !== enabled);
    if (targets.length === 0) { toast.show(t(enabled ? "rules.bulk.nothingToEnable" : "rules.bulk.nothingToDisable"), "info"); return; }
    if (!(await confirmAction(t(enabled ? "rules.bulk.enableConfirm" : "rules.bulk.disableConfirm", { count: targets.length }), { danger: !enabled }))) return;
    setBulkWorking(true); setError(null);
    try {
      const outcome = await runPerRule(targets, (r) => api.updateRule(r.id, ruleToCreate(r, { enabled }), r.updated_at));
      await load();
      reportBulk(outcome, enabled ? "rules.bulk.enabledAll" : "rules.bulk.disabledAll");
    } finally { setBulkWorking(false); }
  }

  async function bulkDelete(list: Rule[], choice: RuleDeleteChoice) {
    setBulkDeleting(null);
    setBulkWorking(true);
    const onFirewalls = choice === "everywhere" ? list.filter((r) => r.deployments.length > 0).map((r) => r.id) : [];
    setRemoving((ids) => [...ids, ...onFirewalls]);
    try {
      let done = await api.bulkDeleteRules(list.map((r) => ({ rule_id: r.id })), choice === "keep");
      let deleted = done.deleted;
      // The server refuses what would cut the way to a firewall: ask once, then send those again with the acknowledgement.
      const risky = done.results.filter((r) => r.error?.code === "MANAGEMENT_PATH_AT_RISK");
      if (risky.length > 0 && await confirmAction(t("rules.management.askAnyway", { hosts: String(risky[0].error?.params?.hosts ?? "") }), { danger: true })) {
        const again = await api.bulkDeleteRules(risky.map((r) => ({ rule_id: r.rule_id, acknowledge_management_risk: true })));
        deleted += again.deleted;
        const redone = new Set(again.results.map((r) => r.rule_id));
        done = { ...again, results: [...done.results.filter((r) => !redone.has(r.rule_id)), ...again.results] };
      }
      const failed = done.results.filter((r) => r.status === "failed");
      setSelected(new Set());
      await load();
      if (deleted > 0) toast.show(t("rules.bulkDelete.done", { count: deleted }), "success");
      if (failed.length > 0) {
        const names = failed.slice(0, 5).map((f) => list.find((r) => r.id === f.rule_id)?.description ?? f.rule_id).join(", ");
        setError(t("rules.bulkDelete.failedSome", { count: failed.length, names, reason: errorMessage(new ApiError(409, "", failed[0].error?.code, failed[0].error?.params as Record<string, string> | undefined), "common.deleteFailed") }));
      }
    } catch (e) { setError(errorMessage(e, "common.deleteFailed")); }
    finally { setRemoving((ids) => ids.filter((x) => !onFirewalls.includes(x))); setBulkWorking(false); }
  }

  async function bulkClone() {
    if (!(await confirmAction(t("rules.bulk.cloneConfirm", { count: selectedRules.length }), { confirmLabel: t("rules.bulk.clone", { count: selectedRules.length }) }))) return;
    setBulkWorking(true); setError(null);
    try {
      const outcome = await runPerRule(selectedRules, (r) => api.createRule(ruleToCreate(r, { description: copyDescription(r.description, t("rules.copySuffix")) })), () => false);
      await load();
      reportBulk(outcome, "rules.bulk.clonedAll");
    } finally { setBulkWorking(false); }
  }

  // "Mark as reviewed" (R22): one call per rule, with the same question as for a single rule.
  async function recertifyRules(list: Rule[]) {
    if (!lifecycleCfg || list.length === 0) return;
    const days = lifecycleCfg.reviewIntervalDays;
    if (!(await confirmAction(list.length === 1 ? t("ruleLifecycle.recertifyConfirm", { name: list[0].description, days }) : t("ruleLifecycle.bulk.confirm", { count: list.length, days }), { confirmLabel: t("ruleLifecycle.recertify") }))) return;
    setBulkWorking(true); setError(null);
    try {
      const outcome = await runRecertify(list, (r) => api.recertifyRule(r.id));
      await load();
      if (outcome.done.length > 0) toast.show(t("ruleLifecycle.bulk.done", { count: outcome.done.length }), "success");
      if (outcome.failed.length > 0) setError(t("ruleLifecycle.bulk.failedSome", { count: outcome.failed.length, names: outcome.failed.slice(0, 5).map((f) => f.item.description).join(", "), reason: errorMessage(outcome.failed[0].error, "ruleLifecycle.recertifyFailed") }));
    } finally { setBulkWorking(false); }
  }

  return (
    <div>
      <PageHeader
        title={selectedGroup ? t("rules.groupTitle", { name: selectedGroup.name }) : t("rules.title")}
        info={t("rules.subtitle")}
        actions={tab === "managed" ? (
          <>
            <WriteLock permission="policy.write">
              <Button variant="outline" onClick={() => setShowAdopt(true)} disabled={readOnly}>
                <Download size={16} />
                {t("rules.adopt.button")}
              </Button>
            </WriteLock>
            <WriteLock permission="policy.write">
              <Button onClick={() => openEditor(null)} disabled={readOnly}>
                <Plus size={16} />
                {t("rules.new")}
              </Button>
            </WriteLock>
          </>
        ) : undefined}
        tabs={<AreaNav area="rules" active={tab} hide={lifecycleCfg ? [] : ["lifecycle"]} />}
      />

      {tab === "live" ? (
        <LiveRulesDrift onEditRule={editRuleById} onRulesChanged={async () => { await load(); }} />
      ) : tab === "lifecycle" && lifecycleCfg ? (
        <RuleLifecycleReport config={lifecycleCfg} onChanged={load} />
      ) : (
        <>
      {error && <div className="mb-4"><p role="alert" className="text-sm text-red-600">{error}</p><Button variant="ghost" onClick={load}>{t("rules.retry")}</Button></div>}
      {removing.length > 0 && (
        <p role="status" className="mb-4 flex items-center gap-2 text-sm text-slate-600" data-testid="rules-removing">
          <Spinner size={14} />{t("rules.removing", { names: removing.map((id) => rules?.find((r) => r.id === id)?.description ?? "").filter(Boolean).join(", ") || "…" })}
        </p>
      )}

      <FilterBar
        className="mb-4"
        search={{ value: search, onChange: setSearch, placeholder: t("rules.searchPlaceholder"), label: t("rules.searchLabel") }}
        filters={[
          { key: "group", label: t("rules.groupFilter"), value: groupFilter, onChange: setGroupFilter, allLabel: t("rules.allGroups"), options: groups.map((g) => ({ value: g.id, label: g.name })) },
          { key: "state", label: t("rules.stateFilter"), value: stateFilter, onChange: setStateFilter, allLabel: t("rules.allStates"), options: workflowStates.map((value) => ({ value, label: t(`workflow.${value}`) })) },
          ...((categories.list ?? []).length > 0 ? [{ key: "category", label: t("categoryAssign.filter"), value: categoryFilter, onChange: setCategoryFilter, allLabel: t("categoryAssign.allCategories"), options: (categories.list ?? []).map((c) => ({ value: c.id, label: c.name })) }] : []),
          { key: "usage", label: t("rules.usage.filter"), value: usageFilter, onChange: setUsageFilter, allLabel: t("rules.usage.all"), options: ["used", "unused", "collecting", "unknown"].map((value) => ({ value, label: t(`rules.usage.${value}`) })) },
        ]}
        onReset={() => { setSearch(""); setStateFilter(""); setCategoryFilter(""); setUsageFilter(""); setLifecycleFilter(""); setGroupFilter(selectedGroup ? groupFilter : ""); }}
        segment={!phoneScreen && shownRules.length > 0 ? (
          <SegmentedControl
            label={t("rules.view.label")}
            value={view}
            onChange={setView}
            options={[{ value: "table", label: t("rules.view.table") }, { value: "cards", label: t("rules.view.cards") }]}
          />
        ) : undefined}
        trailing={rules ? (
          <>
            <StatChip tone="warning" count={groupRules.filter((r) => r.workflow_state === "draft").length} label={t("rules.chip.draft")} />
            <StatChip tone="info" count={groupRules.filter((r) => ["attention", "cleanup", "pending"].includes(r.workflow_state)).length} label={t("rules.chip.review")} />
            <StatChip tone="success" count={groupRules.filter((r) => r.workflow_state === "synced").length} label={t("rules.chip.synced")} />
            {lifecycleCfg && (["review_due", "expiring", "problem"] as const).map((f) => (
              <StatChip key={f} tone={f === "problem" ? "danger" : f === "expiring" ? "info" : "warning"} count={lifecycleCount(f)} label={t(`ruleLifecycle.chip.${f}`)}
                onClick={() => setLifecycleFilter((current) => (current === f ? "" : f))} active={lifecycleFilter === f} />
            ))}
            {!phoneScreen && <Button variant="ghost" aria-keyshortcuts="?" onClick={() => setShowKeys(true)}><Keyboard size={14} />{t("rules.keys.open")}</Button>}
          </>
        ) : undefined}
      />
      <WriteLockNote permission="policy.deploy" what={t("permissionLock.what.rollout")} className="mb-3" />
      {selectedGroup && <p className="mb-3 text-sm text-slate-500">{t("rules.groupSummary", { members: selectedGroup.host_ids.length, rules: groupRules.length })}<Link href="/groups" className="text-sky-700 underline">{t("rules.manageMembers")}</Link></p>}
      {ruleFilter && <Button variant="ghost" onClick={() => setGroupFilter(groupFilter)}>{selectedGroup ? t("rules.showAllInGroup") : t("rules.showAll")}</Button>}
      {shownRules.length > 0 && !readOnly && (selectedRules.length > 0 || pendingRuleIds.length > 0 || effectiveView === "cards") && (
        <div className="mb-3 flex flex-wrap items-center gap-3 rounded-xl border border-slate-200 bg-white px-4 py-2.5 text-sm">
          {effectiveView === "cards" && (
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={allPageSelected} onChange={(e) => setSelected((current) => {
                const next = new Set(current);
                for (const r of pageRules) { if (e.target.checked) next.add(r.id); else next.delete(r.id); }
                return next;
              })} />
              {t("rules.bulk.selectAll")}
            </label>
          )}
          {selectedRules.length > 0 && <>
            <span className="text-slate-600">{t("rules.bulk.selected", { count: selectedRules.length })}</span>
            {pageCount > 1 && !allShownSelected && <Button variant="ghost" onClick={() => setSelected(new Set(shownRules.map((r) => r.id)))}>{t("rules.paging.selectAll", { count: shownRules.length.toLocaleString(locale) })}</Button>}
            <WriteLock permission="policy.deploy"><Button disabled={!canDeploy || selectedRules.length > BULK_RULE_LIMIT} onClick={() => setShowBulk(true)}><Rocket size={14} />{t("rules.bulk.review", { count: selectedRules.length })}</Button></WriteLock>
            <Button variant="outline" disabled={bulkWorking} onClick={() => bulkSetEnabled(false)}><Power size={14} />{t("rules.bulk.disable")}</Button>
            <Button variant="outline" disabled={bulkWorking} onClick={() => bulkSetEnabled(true)}>{t("rules.bulk.enable")}</Button>
            <Button variant="outline" disabled={bulkWorking} onClick={bulkClone}><Copy size={14} />{t("rules.bulk.clone", { count: selectedRules.length })}</Button>
            <WriteLock permission="policy.deploy"><Button variant="outline" disabled={bulkWorking || !canDeploy || selectedRules.length > BULK_RULE_LIMIT} onClick={() => setBulkDeleting(selectedRules)}><Trash2 size={14} />{t("rules.bulkDelete.button", { count: selectedRules.length })}</Button></WriteLock>
            {lifecycleCfg && mayRecertify && <Button variant="outline" disabled={bulkWorking} onClick={() => recertifyRules(selectedRules)}><CalendarCheck size={14} />{t("ruleLifecycle.bulk.recertify", { count: selectedRules.length })}</Button>}
            <Button variant="ghost" onClick={() => setSelected(new Set())}>{t("rules.bulk.clear")}</Button>
            {selectedRules.length > BULK_RULE_LIMIT && <span className="text-xs text-red-600">{t("rules.bulk.limit", { max: BULK_RULE_LIMIT })}</span>}
          </>}
          {pendingRuleIds.length > 0 && (
            <Button className="ml-auto" variant="secondary" disabled={bulkConfirming} loading={bulkConfirming} onClick={() => handleBulkConfirm(pendingRuleIds.slice(0, BULK_RULE_LIMIT))}>
              <ShieldCheck size={14} />{t("rules.bulk.confirmPending", { count: pendingRuleIds.length })}
            </Button>
          )}
        </div>
      )}
      <div ref={listTop} className="flex flex-col gap-4">
        {rules === null && !error && <Card className="p-6"><Loading>{t("rules.loading")}</Loading></Card>}
        {rules !== null && shownRules.length === 0 && (
          <EmptyState
            icon={Shield}
            title={groupFilter && !selectedGroup ? t("rules.groupGone") : groupRules.length === 0 ? (selectedGroup ? t("rules.groupEmpty") : t("rules.none")) : t("rules.noMatch")}
            action={groupRules.length === 0 && (!groupFilter || selectedGroup)
              ? <WriteLock permission="policy.write"><Button disabled={readOnly} onClick={() => openEditor(null)}>{selectedGroup ? t("rules.createFirstForGroup") : t("rules.createFirst")}</Button></WriteLock>
              : <Button variant="ghost" onClick={() => { setSearch(""); setStateFilter(""); setCategoryFilter(""); setUsageFilter(""); setLifecycleFilter(""); setGroupFilter(selectedGroup ? groupFilter : ""); }}>{t("rules.resetSelection")}</Button>}
          />
        )}
        {effectiveView === "table" && shownRules.length > 0 && (
          <div>
          <RulesTable
            rules={pageRules} hostsById={hostsById} usage={usageById} selected={selected}
            onSelectionChange={(next) => setSelected(next)}
            sort={sort} onSortChange={(next) => setSort(next ? (next as SortState) : { key: "description", dir: "asc" })}
            secondsLeft={secondsLeft} confirmingId={confirmingId} readOnly={readOnly} removing={removing} cursorId={cursorId}
            categories={categories.byId} canDeploy={canDeploy}
            lifecycle={lifecycleCfg ? { config: lifecycleCfg, canRecertify: mayRecertify, onOpen: (rule) => setLifecycleRule(rule), onRecertify: (rule) => recertifyRules([rule]) } : null}
            onEdit={(rule) => openEditor(rule)} onPreview={(rule) => setReview({ rule, mode: "preview" })} onHistory={(rule) => setReview({ rule, mode: "history" })}
            onDuplicate={(rule) => openEditor(rule, true)} onDelete={handleDelete} onConfirm={handleConfirm}
            guardedDelete={guarded_change.visible && mayGuardRemove ? (rule) => setGuardedRule(rule) : null}
          />
          </div>
        )}
        <fieldset disabled={readOnly} className="contents">
        {effectiveView === "cards" && pageRules.map((rule) => {
          return (
            <Card key={rule.id} data-row-id={rule.id} aria-current={cursorId === rule.id ? "true" : undefined} className={cursorId === rule.id ? `p-5 ${CURSOR_CLASS}` : "p-5"}>
              <div className="flex flex-col items-start justify-between gap-4 sm:flex-row">
                <div className="flex min-w-0 gap-3">
                  {!readOnly && <input type="checkbox" className="mt-1 shrink-0" aria-label={t("rules.bulk.selectRule", { name: rule.description })} checked={selected.has(rule.id)} onChange={() => toggleSelected(rule.id)} />}
                  <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="font-medium text-slate-900">{rule.description}</h2>
                    <ActionBadge action={rule.action} />
                    <WorkflowBadge state={rule.workflow_state} />
                    <ApprovalBadge kind="rule" id={rule.id} />
                  </div>
                  {lifecycleCfg && <LifecycleBadges lifecycle={rule.lifecycle} config={lifecycleCfg} />}
                  <p className="mt-1 text-sm text-slate-500">
                    {rule.interface} · {rule.direction === "in" ? t("rules.dirIn") : t("rules.dirOut")} · {wordText(t, "ipprotocol", rule.ipprotocol) ?? rule.ipprotocol} · {rule.protocol} ·{" "}
                    {rule.source_net}
                    {rule.source_port ? `:${rule.source_port}` : ""} → {rule.destination_net}
                    {rule.destination_port ? `:${rule.destination_port}` : ""}
                  </p>
                  <p className="mt-2 text-xs text-slate-500">{t("rules.targets", { active: rule.workflow_counts.active_targets, total: rule.workflow_counts.targets })}{rule.workflow_counts.retained > 0 ? t("rules.retainedTargets", { count: rule.workflow_counts.retained }) : ""}{!rule.enabled ? t("rules.disabledSuffix") : ""}</p>
                  <CategoryTags ids={rule.category_ids} categories={categories.byId} className="mt-2" />
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {rule.target_group_ids.map(id => <span key={id} className="rounded-full bg-blue-50 px-2.5 py-0.5 text-xs text-blue-800">{t("rules.groupTag", { name: groups.find(g => g.id === id)?.name ?? id.slice(0, 8) })}</span>)}
                    {rule.target_host_ids.map((id) => (
                      <span key={id} className="rounded-full bg-slate-100 px-2.5 py-0.5 text-xs text-slate-600">
                        {hostsById.get(id)?.name ?? id.slice(0, 8)}
                      </span>
                    ))}
                  </div>
                  </div>
                </div>
                <div className="flex shrink-0 flex-wrap gap-2">
                  <Button variant="outline" onClick={() => openEditor(rule)} disabled={rule.deployments.some(d => ["pending", "revert_failed"].includes(d.status))}><Pencil size={14} />{t("rules.edit")}</Button>
                  <WriteLock permission="policy.deploy"><Button onClick={() => setReview({ rule, mode: "preview" })} disabled={!canDeploy}><Rocket size={14} />{t("rules.reviewPush")}</Button></WriteLock>
                  <Tooltip content={t("rules.historyTitle")}><Button variant="ghost" onClick={() => setReview({ rule, mode: "history" })} aria-label={t("rules.historyTitle")}><History size={14} /></Button></Tooltip>
                  <Tooltip content={t("rules.duplicateTitle")}><Button variant="ghost" onClick={() => openEditor(rule, true)} aria-label={t("rules.duplicateTitle")}><Copy size={14} /></Button></Tooltip>
                  {lifecycleCfg && <Tooltip content={t("ruleLifecycle.rowAction.open")}><Button variant="ghost" onClick={() => setLifecycleRule(rule)} aria-label={t("ruleLifecycle.rowAction.open")}><CalendarClock size={14} /></Button></Tooltip>}
                  {guarded_change.visible && <GuardedRemoveButton ruleId={rule.id} ruleName={rule.description} hosts={guardedRemoveHosts(rule.deployments)} onChanged={load} />}
                  <Button variant="dangerSubtle" onClick={() => handleDelete(rule.id)} disabled={removing.includes(rule.id)}>
                    <Trash2 size={14} />
                    {t("rules.delete")}
                  </Button>
                </div>
              </div>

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
        {pageCount > 1 && (
          <nav aria-label={t("rules.paging.label")} className="flex flex-wrap items-center justify-between gap-2 text-sm text-slate-600">
            <span>{t("rules.paging.range", { from: (page * RULE_PAGE_SIZE + 1).toLocaleString(locale), to: (page * RULE_PAGE_SIZE + pageRules.length).toLocaleString(locale), total: shownRules.length.toLocaleString(locale) })}</span>
            <span className="flex items-center gap-2">
              <Button variant="ghost" disabled={page === 0} onClick={() => showPage(page - 1)}><ChevronLeft size={14} />{t("logs.back")}</Button>
              <span>{t("logs.page", { page: (page + 1).toLocaleString(locale), pages: pageCount.toLocaleString(locale) })}</span>
              <Button variant="ghost" disabled={page >= pageCount - 1} onClick={() => showPage(page + 1)}>{t("logs.next")}<ChevronRight size={14} /></Button>
            </span>
          </nav>
        )}
      </div>
      {!selectedGroup && <HostLocalRules hosts={hosts} reloadKey={adoptReload} onAdopt={(id) => { setAdoptHostId(id); setShowAdopt(true); }} />}
        </>
      )}

      <fieldset disabled={readOnly} className="contents">
      {showAdopt && <AdoptRulesModal hosts={hosts} initialHostId={adoptHostId} onClose={() => { setShowAdopt(false); setAdoptHostId(undefined); }} onAdopted={() => { load(); setAdoptReload((n) => n + 1); }} />}
      {showKeys && (
        <Modal title={t("rules.keys.title")} onClose={() => setShowKeys(false)}>
          <p className="mb-3 text-sm text-slate-600">{t("rules.keys.intro")}</p>
          <dl className="divide-y divide-slate-100 text-sm">
            {SHORTCUTS.map((s) => (
              <div key={s.action} className="flex items-center justify-between gap-4 py-2">
                <dt className="text-slate-800">{t(`rules.keys.${s.action}`)}</dt>
                <dd className="flex shrink-0 gap-1">{s.keys.map((k) => <kbd key={k} className="rounded border border-slate-300 bg-slate-50 px-1.5 py-0.5 font-mono text-xs text-slate-700">{k}</kbd>)}</dd>
              </div>
            ))}
          </dl>
          <p className="mt-3 text-xs text-slate-500">{t("rules.keys.writeNote")}{readOnly && ` ${t("rules.keys.readOnly")}`}</p>
        </Modal>
      )}
      {lifecycleCfg && lifecycleRule && <RuleLifecycleDialog rule={lifecycleRule} initial={lifecycleRule.lifecycle ?? null} config={lifecycleCfg} onClose={() => setLifecycleRule(null)} onChanged={load} />}
      {bulkDeleting && <BulkDeleteRulesDialog rules={bulkDeleting} onCancel={() => setBulkDeleting(null)} onChoose={(choice) => bulkDelete(bulkDeleting, choice)} />}
      {showBulk && <BulkDeployModal rules={selectedRules} onClose={() => setShowBulk(false)} onDone={() => { setSelected(new Set()); load(); }} />}
      {deleting && (
        <RuleDeleteDialog name={deleting.description} firewalls={deleting.deployments.map((d) => d.host_name)} keepBlocked={deleting.deployments.some((d) => !!d.revert_deadline)} onCancel={() => setDeleting(null)}
          onChoose={(choice: RuleDeleteChoice) => { const id = deleting.id; setDeleting(null); void performDelete(id, choice); }} />
      )}
      {guardedRule && <GuardedRemoveDialog ruleId={guardedRule.id} ruleName={guardedRule.description} hosts={guardedRemoveHosts(guardedRule.deployments)} onClose={() => { setGuardedRule(null); load(); }} />}
      {review && <RuleReview rule={review.rule} mode={review.mode} onClose={() => setReview(null)} onDeployed={() => { setReview(null); load(); }} onChanged={load} onRestore={snapshot => openEditor(review.rule, false, snapshot)} />}
      {showModal && (
        <Modal title={editing ? t("rules.editDraft") : t("rules.new")} onClose={() => setShowModal(false)}>
          <form onSubmit={handleCreate} onChange={() => setFormError(null)} className="max-h-[70vh] space-y-4 overflow-y-auto pr-1">
            <FormError error={formError} />
            <FieldGroup label={t("common.description")}>
              <Input
                required
                value={form.description}
                onChange={(e) => setForm({ ...form, description: e.target.value })}
                placeholder={t("rules.descriptionPlaceholder")}
              />
            </FieldGroup>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <FieldGroup label={t("natReview.field.interface")}>
                {manualInterface || interfaceOptions.length === 0 ? (
                  <Input
                    required
                    value={form.interface}
                    onChange={(e) => setForm({ ...form, interface: e.target.value })}
                    placeholder="lan"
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
              <FieldGroup label={t("fields.direction")}>
                <Select
                  value={form.direction}
                  onChange={(e) => setForm({ ...form, direction: e.target.value as RuleDirection })}
                >
                  <option value="in">{t("rules.dirIn")}</option>
                  <option value="out">{t("rules.dirOut")}</option>
                </Select>
              </FieldGroup>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <FieldGroup label={t("nat.protocol")}>
                <Select
                  value={protocolSelectValue}
                  onChange={(e) => setForm({ ...form, protocol: e.target.value })}
                >
                  {protocolSelectOptions.map((opt) => (
                    <option key={opt.name} value={opt.name}>
                      {opt.label}
                    </option>
                  ))}
                </Select>
              </FieldGroup>
              <FieldGroup label={t("fields.action")}>
                <Select
                  value={form.action}
                  onChange={(e) => {
                    const action = e.target.value as RuleAction;
                    // A new block/reject rule belongs in front of the allow rules unless the user chose otherwise.
                    const placement = !editing && !placementTouched ? (action === "pass" ? "end" : "top") : form.placement;
                    setForm({ ...form, action, placement });
                  }}
                >
                  <option value="pass">{t("rules.actionPass")}</option>
                  <option value="block">{t("rules.actionBlock")}</option>
                  <option value="reject">{t("rules.actionReject")}</option>
                </Select>
              </FieldGroup>
            </div>

            {editing && editing.deployments.length > 0 ? (
              // Already rolled out: the rule sits wherever it sits now (it may have been moved). The position is not a
              // property of the draft any more; it is changed in the live order view.
              <p className="text-sm text-slate-600">
                {t("rules.placementDeployed")}{" "}
                <button type="button" className="text-brand-700 underline" onClick={() => { setShowModal(false); router.push("/rules/live"); }}>
                  {t("rules.placementGoLive")}
                </button>
              </p>
            ) : (
              <div className="space-y-2">
                <FieldGroup label={t("rules.placement")} hint={t("rules.placementInfo")}>
                  <Select
                    value={form.placement ?? "end"}
                    onChange={(e) => { setPlacementTouched(true); setForm({ ...form, placement: e.target.value as "end" | "top" }); }}
                  >
                    <option value="end">{t("rules.placementEnd")}</option>
                    <option value="top">{t("rules.placementTop")}</option>
                  </Select>
                </FieldGroup>
                {form.action !== "pass" && (form.placement ?? "end") === "end" && (
                  <p className="text-xs text-amber-700" role="note">{t("rules.placementBlockEnd")}</p>
                )}
              </div>
            )}

            {lifecycleCfg && (
              <LifecycleEditorSection
                rule={editing} config={lifecycleCfg} draft={newLifecycle} onDraftChange={setNewLifecycle} seed={lifecycleSeed} action={form.action}
                can={{ write: canWrite, deploy: canDeploy }} onChanged={load} onPendingSave={(store) => { lifecyclePending.current = store; setLifecycleDirty(store !== null); }}
              />
            )}

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <FieldGroup label={t("natReview.field.source")}>
                <ComboInput
                  required
                  value={form.source_net}
                  onChange={(v) => setForm({ ...form, source_net: v })}
                  options={netComboOptions}
                  placeholder={t("rules.netPlaceholder")}
                />
              </FieldGroup>
              <FieldGroup label={t("nat.sourcePortOptional")}>
                <ComboInput
                  value={form.source_port ?? ""}
                  onChange={(v) => setForm({ ...form, source_port: v || null })}
                  options={portComboOptions}
                />
              </FieldGroup>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <FieldGroup label={t("natReview.field.destination")}>
                <ComboInput
                  required
                  value={form.destination_net}
                  onChange={(v) => setForm({ ...form, destination_net: v })}
                  options={netComboOptions}
                  placeholder={t("rules.netPlaceholder")}
                />
              </FieldGroup>
              <FieldGroup label={t("nat.destinationPortOptional")}>
                <ComboInput
                  value={form.destination_port ?? ""}
                  onChange={(v) => setForm({ ...form, destination_port: v || null })}
                  options={portComboOptions}
                />
              </FieldGroup>
            </div>

            <AllowAllWarning rule={form} />

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <FieldGroup label={t("nat.ipVersion")}><Select value={form.ipprotocol} onChange={e => setForm({ ...form, ipprotocol: e.target.value })}><option value="inet">IPv4</option><option value="inet6">IPv6</option><option value="inet46">{t("review.value.ipprotocol.inet46")}</option></Select>{icmp6Wrong && <p className="mt-1 text-xs text-red-600">{t("rules.icmp6NeedsIpv6")}</p>}</FieldGroup>
              <div className="space-y-2">
                <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={form.enabled} onChange={e => setForm({ ...form, enabled: e.target.checked })} />{t("rules.active")}</label>
                <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={!!form.log} onChange={e => setForm({ ...form, log: e.target.checked })} />{t("rules.logPackets")}</label>
              </div>
            </div>
            <CategoryPicker kind="rule" value={form.category_ids ?? null} onChange={(next) => setForm({ ...form, category_ids: next })} categories={categories.list} failed={categories.failed} />
            <FieldGroup label={t("rules.deviceGroups")}>
              <div className="space-y-2 rounded-lg border border-slate-200 p-3">
                {groups.length === 0 && <p className="text-sm text-slate-500">{t("rules.createGroupsHint")}</p>}
                {groups.map(group => <label key={group.id} className="flex items-center gap-2 text-sm"><input type="checkbox" checked={form.target_group_ids.includes(group.id)} onChange={() => setForm(f => ({ ...f, target_group_ids: f.target_group_ids.includes(group.id) ? f.target_group_ids.filter(id => id !== group.id) : [...f.target_group_ids, group.id] }))} />{t("rules.groupHosts", { name: group.name, count: group.host_ids.length })}</label>)}
              </div>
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

            <div className="flex justify-end gap-2 pt-2">
              <Button type="button" variant="ghost" onClick={() => setShowModal(false)}>
                {t("common.cancel")}
              </Button>
              <Button type="submit" disabled={saving || icmp6Wrong || (!!editing && !session?.restored && !dirty && !lifecycleDirty)} loading={saving}>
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
      {(d.status === "error" || d.status === "success") && d.message && (
        <span className="text-slate-400">— {ts(d.message ?? "")}</span>
      )}
    </li>
  );
}

// Native <datalist> only filters by an option's `value`, so a lookup like
// "https" never surfaces an alias whose *description* says "DC_MGMT net"
// or a well-known port whose name isn't the value we actually want to
// insert (443, not the string "https" — see WELL_KNOWN_PORTS). This
// filters against value AND label and always inserts the option's value.
function ComboInput({
  value,
  onChange,
  options,
  placeholder,
  required,
}: {
  value: string;
  onChange: (value: string) => void;
  options: ComboOption[];
  placeholder?: string;
  required?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const query = value.trim().toLowerCase();
  const suggestions = (
    query ? options.filter((o) => o.value.toLowerCase().includes(query) || o.label.toLowerCase().includes(query)) : options
  ).slice(0, 20);

  return (
    <div className="relative">
      <Input
        required={required}
        value={value}
        placeholder={placeholder}
        onChange={(e) => onChange(e.target.value)}
        onFocus={() => setOpen(true)}
        onBlur={() => setTimeout(() => setOpen(false), 150)}
      />
      {open && suggestions.length > 0 && (
        <ul className="absolute z-10 mt-1 max-h-56 w-full overflow-y-auto rounded-lg border border-slate-200 bg-white py-1 shadow-lg">
          {suggestions.map((o) => (
            <li key={o.value}>
              <button
                type="button"
                className="block w-full px-3 py-1.5 text-left text-sm hover:bg-slate-50"
                onMouseDown={(e) => e.preventDefault()}
                onClick={() => {
                  onChange(o.value);
                  setOpen(false);
                }}
              >
                <span className="font-medium text-slate-800">{o.value}</span>
                {o.label && o.label !== o.value && <span className="ml-1.5 text-slate-400">{o.label}</span>}
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
