"use client";

import { LoadError } from "@/components/ui/LoadError";
import { useChanged } from "@/lib/useDirty";
import { Badge } from "@/components/ui/Badge";
import { AdoptAssistantModal } from "@/components/AdoptAssistantModal";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Column, DataTable } from "@/components/ui/DataTable";
import { EmptyState } from "@/components/ui/EmptyState";
import { FieldGroup, Input, Select } from "@/components/ui/Field";
import { PageHeader } from "@/components/ui/PageHeader";
import { Modal } from "@/components/ui/Modal";
import { Skeleton } from "@/components/ui/Skeleton";
import { StatusDot } from "@/components/ui/StatusDot";
import { useToast } from "@/components/ui/Toast";
import { api, ApiError, Host, HostUpdate, PolicyHierarchyGroup } from "@/lib/api";
import { sameTarget } from "@/lib/hostAddress";
import { useCan } from "@/lib/usePermissions";
import { mayRead } from "@/lib/mayRead";
import { ExternalLink, Network, Pencil, Plus, Trash2 } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { Tooltip } from "@/components/ui/Tooltip";
import { useLanguage } from "@/components/LanguageProvider";
import { BlueprintHostAction, BlueprintRunBadge, useOpenBlueprintRuns } from "@/components/BlueprintHostBits";
import { TlsPinControl, TlsPinValue } from "@/components/TlsPinControl";
import { ShieldAlert, ShieldCheck } from "lucide-react";
import { WriteLock, WriteLockNote } from "@/components/ui/WriteLock";
import { setupHref } from "@/lib/guardedChangeSubpages";

export default function HostsPage() {
  const readOnly = !useCan("hosts.manage");
  const toast = useToast();
  const { t, ts, errorMessage } = useLanguage();
  const [hosts, setHosts] = useState<Host[] | null>(null);
  const [hierarchyGroups, setHierarchyGroups] = useState<PolicyHierarchyGroup[]>([]);
  const [scLocked, setScLocked] = useState<Set<string>>(new Set());   // firewalls held by a Guarded Change lock
  const [error, setError] = useState<string | null>(null);
  const [editHost, setEditHost] = useState<Host | null>(null);
  const [deleting, setDeleting] = useState<{ id: string; name: string } | null>(null);
  const [deleteName, setDeleteName] = useState("");
  const mayAdopt = useCan("policy.write");
  const router = useRouter();
  // A firewall that was just added (and answered; /hosts/new hands its id over): offer to take over what is on it already. Nothing is read before the click.
  const [added, setAdded] = useState<Host | null>(null);
  const [adopting, setAdopting] = useState<Host | null>(null);
  const openRuns = useOpenBlueprintRuns();   // R20: hosts whose set-up from a blueprint is still open (empty while blueprints are off)

  async function load() {
    try {
      // The hierarchy groups are only a column and a form field here (policy.read): a role that may read hosts but not the policy must
      // still see its firewalls, so the groups are not asked without the right (their 403 used to fail the whole page).
      const [hostList, groupList] = await Promise.all([api.listHosts(), mayRead("policy.read").then((may) => (may ? api.listPolicyHierarchyGroups() : []))]);
      mayRead("guarded_change.read").then((may) => (may ? api.guardedChangeLocks() : [])).then((l) => setScLocked(new Set(l.map((x) => x.host_id)))).catch(() => setScLocked(new Set()));
      setHosts(hostList);
      setHierarchyGroups(groupList);
      setError(null);
      const justAdded = new URLSearchParams(window.location.search).get("added");
      if (justAdded) {
        setAdded(hostList.find((h) => h.id === justAdded && h.enabled) ?? null);
        window.history.replaceState(null, "", window.location.pathname);   // offered once, not again after a reload
      }
    } catch (e) {
      setError(errorMessage(e, "hosts.loadFailed"));
    }
  }

  useEffect(() => {
    load();
  }, []);

  // One delete at a time (RV15a N3): a double click, or Enter plus a click, sent the call twice and the second one answered 404 after the success.
  const deleteRunning = useRef(false);
  const [deleteBusy, setDeleteBusy] = useState(false);
  async function handleDelete() {
    if (!deleting || deleteRunning.current) return;
    deleteRunning.current = true;
    setDeleteBusy(true);
    try {
      await api.deleteHost(deleting.id, deleteName);
      setDeleting(null);
      await load();
      toast.show(t("hosts.deleted", { name: deleting.name }), "success");
    } catch (e) {
      setDeleting(null);
      setError(errorMessage(e, "common.requestFailed"));
    } finally {
      deleteRunning.current = false;
      setDeleteBusy(false);
    }
  }

  const columns: Column<Host>[] = [
    {
      key: "name", header: t("hosts.name"), priority: "primary",
      cell: (host) => (
        <span className="inline-flex max-w-full items-center gap-2 font-medium">
          <Link href={`/hosts/${host.id}`} className="min-w-0 break-words text-sky-700 hover:underline">{host.name}</Link>
          <BlueprintRunBadge run={openRuns[host.id]} />
          <Tooltip content={host.tls_pinned && host.verify_tls ? t("tls.pinnedTip", { fp: (host.tls_fingerprint ?? "").slice(0, 23) }) : host.verify_tls ? t("tls.systemTip") : t("tls.insecureTip")} focusable>
            {host.tls_pinned && host.verify_tls ? <ShieldCheck size={15} className="shrink-0 text-emerald-600" aria-label={t("tls.pinned")} /> : <ShieldAlert size={15} className={`shrink-0 ${host.verify_tls ? "text-slate-400" : "text-flame-600"}`} aria-label={host.verify_tls ? t("tls.notPinned") : t("tls.insecure")} />}
          </Tooltip>
        </span>
      ),
    },
    {
      key: "status", header: t("hosts.status"), priority: "primary",
      cell: (host) => (
        <div>
          <StatusDot status={host.status} />
          {scLocked.has(host.id) && <Link href={setupHref(host.id)} className="ml-2"><Badge tone="danger">{t("guarded_change.host.lockBadge")}</Badge></Link>}
          {host.status_detail && <div className="mt-0.5 max-w-xs break-words text-xs text-slate-500" title={ts(host.status_detail)}>{ts(host.status_detail)}</div>}
        </div>
      ),
    },
    { key: "address", header: t("hosts.address"), priority: "high", className: "text-slate-500", cell: (host) => host.base_url },
    {
      key: "carp", header: "CARP", priority: "high",
      cell: (host) => host.carp_status ? (
        <div>
          <Badge tone={host.carp_status === "MASTER" ? "success" : "warning"}>{host.carp_status}</Badge>
          {/* CARP maintenance mode is what the planned handover (Open maintenance > Switch CARP to partner) sets: BACKUP then is on purpose, not a fault. */}
          {host.carp_maintenance_mode && <div className="mt-0.5 max-w-xs text-xs text-slate-500">{host.carp_status === "BACKUP" ? t("hosts.carpHandedOver") : t("hosts.carpMaintenanceStillMaster")}</div>}
        </div>
      ) : <span className="text-slate-300">—</span>,
    },
    { key: "cluster", header: t("hosts.cluster"), priority: "medium", cell: (host) => host.cluster_name ? <Badge tone="neutral">{host.cluster_name}</Badge> : <span className="text-slate-300">—</span> },
    {
      key: "hierarchy", header: t("hosts.policyHierarchy"), priority: "low",
      cell: (host) => host.policy_hierarchy_group_id ? (
        <Link href={`/policy-hierarchy?group=${host.policy_hierarchy_group_id}`} className="rounded-full bg-blue-50 px-2.5 py-0.5 text-xs text-blue-800 hover:underline">
          {hierarchyGroups.find((g) => g.id === host.policy_hierarchy_group_id)?.name ?? host.policy_hierarchy_group_id.slice(0, 8)}
        </Link>
      ) : <span className="text-slate-300">—</span>,
    },
  ];

  return (
    <>
      {/* Read-only accounts: the write controls are disabled one by one (header button, row actions, dialogs). The table itself must
          stay outside a disabled fieldset, or its read-only controls (details, sorting) would be disabled too. */}
      <PageHeader
        title={t("nav.items.hosts")}
        actions={
          <>
          <BlueprintHostAction />
          <WriteLock permission="hosts.manage">
            <Button disabled={readOnly} onClick={() => router.push("/hosts/new")}>
              <Plus size={16} />
              {t("hosts.add")}
            </Button>
          </WriteLock>
          </>
        }
      />

      <WriteLockNote permission="hosts.manage" what={t("permissionLock.what.hosts")} />
      {error && <LoadError message={error} onRetry={() => void load()} />}
      {added && mayAdopt && (
        <div role="status" className="mb-4 flex flex-wrap items-center gap-3 rounded-lg border border-[rgb(var(--tone-info-border))] bg-[rgb(var(--tone-info-bg))] p-3 text-sm text-[rgb(var(--tone-info-text))]">
          <p className="min-w-0 flex-1">{t("adopt.assistant.offer", { name: added.name })}</p>
          <Button onClick={() => setAdopting(added)}>{t("adopt.assistant.button")}</Button>
          <Button variant="ghost" onClick={() => setAdded(null)}>{t("common.close")}</Button>
        </div>
      )}
      {adopting && <AdoptAssistantModal host={adopting} onClose={() => { setAdopting(null); setAdded(null); }} onAdopted={() => {}} />}

      {hosts === null && !error && (
        <Card className="space-y-3 p-5" aria-busy="true">
          {[0, 1, 2].map((i) => <Skeleton key={i} className="h-5 w-full" />)}
        </Card>
      )}
      {hosts && (
        <DataTable
          label={t("nav.items.hosts")}
          rows={hosts}
          rowKey={(host) => host.id}
          columns={columns}
          visibleActions={2}
          actions={(host) => [
            { key: "open", label: t("hosts.openInOpnsense"), icon: ExternalLink, href: host.base_url, external: true },
            { key: "edit", label: t("hosts.edit"), icon: Pencil, onSelect: () => setEditHost(host), disabled: readOnly },
            { key: "delete", label: t("hosts.delete"), icon: Trash2, tone: "danger", onSelect: () => { setDeleting({ id: host.id, name: host.name }); setDeleteName(""); }, disabled: readOnly },
          ]}
          empty={<EmptyState icon={Network} title={t("hosts.empty")} />}
        />
      )}

      <fieldset disabled={readOnly} className="contents">
      {editHost && (
        <EditHostModal
          host={editHost}
          hierarchyGroups={hierarchyGroups}
          onClose={() => setEditHost(null)}
          onSaved={async () => {
            setEditHost(null);
            await load();
            toast.show(t("hosts.saved", { name: editHost.name }), "success");
          }}
        />
      )}
      {deleting && (
        <Modal title={t("hosts.deleteTitle")} onClose={() => setDeleting(null)}>
          <div className="space-y-4 text-sm">
            <p className="text-slate-700">{t("hosts.deleteConfirm")}</p>
            <label className="block">
              <span className="block">{t("hosts.deleteTypeName", { name: deleting.name })}</span>
              <Input className="mt-1" autoFocus autoComplete="off" spellCheck={false} value={deleteName} placeholder={deleting.name} aria-label={t("hosts.deleteTypeNameAria")}
                onChange={(e) => setDeleteName(e.target.value)}
                onKeyDown={(e) => { if (e.key === "Enter" && deleteName === deleting.name) void handleDelete(); }} />
            </label>
            <div className="flex justify-end gap-2">
              <Button variant="ghost" onClick={() => setDeleting(null)}>{t("common.cancel")}</Button>
              <Button variant="danger" disabled={deleteName !== deleting.name} loading={deleteBusy} onClick={handleDelete}>{t("hosts.delete")}</Button>
            </div>
          </div>
        </Modal>
      )}
      </fieldset>
    </>
  );
}

function EditHostModal({ host, hierarchyGroups, onClose, onSaved }: { host: Host; hierarchyGroups: PolicyHierarchyGroup[]; onClose: () => void; onSaved: () => void }) {
  const { t, errorMessage } = useLanguage();
  const [name, setName] = useState(host.name);
  const [baseUrl, setBaseUrl] = useState(host.base_url);
  const [clusterName, setClusterName] = useState(host.cluster_name ?? "");
  const [hierarchyGroupId, setHierarchyGroupId] = useState(host.policy_hierarchy_group_id ?? "");
  const [pin, setPin] = useState<TlsPinValue>({ pem: null, insecure: !host.verify_tls, clear: false });
  const [enabled, setEnabled] = useState(host.enabled);
  const [apiKey, setApiKey] = useState("");
  const [apiSecret, setApiSecret] = useState("");
  const [askedFor, setAskedFor] = useState(false);   // the server wants key and secret (it reads the address its own way)
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const changed = useChanged({ name, baseUrl, clusterName, hierarchyGroupId, pin, enabled, apiKey, apiSecret });
  // The saved API key and secret belong to the saved address: another one needs them typed again.
  const showCredentials = !sameTarget(baseUrl, host.base_url) || askedFor;

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      const payload: HostUpdate = { name, verify_tls: !pin.insecure, enabled, ...(host.version ? { expected_version: host.version } : {}) };
      if (baseUrl.trim() !== host.base_url) payload.base_url = baseUrl.trim();
      if (showCredentials && apiKey.trim() && apiSecret.trim()) {
        payload.api_key = apiKey.trim();
        payload.api_secret = apiSecret.trim();
      }
      if (pin.pem) payload.tls_ca_pem = pin.pem;
      if (pin.clear) payload.clear_tls_pin = true;
      if (clusterName.trim()) {
        payload.cluster_name = clusterName.trim();
      } else {
        payload.clear_cluster_name = true;
      }
      if (hierarchyGroupId) {
        payload.policy_hierarchy_group_id = hierarchyGroupId;
      } else {
        payload.clear_policy_hierarchy_group_id = true;
      }
      await api.updateHost(host.id, payload);
      onSaved();
    } catch (err) {
      if (err instanceof ApiError && err.code === "SECRET_NEEDED_FOR_NEW_TARGET") setAskedFor(true);
      setError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal title={t("hosts.editTitle", { name: host.name })} onClose={onClose}>
      <form onSubmit={handleSubmit} className="space-y-4">
        <FieldGroup label="Name">
          <Input required value={name} onChange={(e) => setName(e.target.value)} />
        </FieldGroup>
        <FieldGroup label={t("hosts.baseUrl")} hint={t("hosts.baseUrlEditHint")}>
          <Input required value={baseUrl} onChange={(e) => { setBaseUrl(e.target.value); setAskedFor(false); }} placeholder="https://192.168.1.1" />
        </FieldGroup>
        {showCredentials && (
          <div className="space-y-3 rounded-xl border border-slate-200 p-3">
            <p className="text-sm text-slate-600">{t("hosts.newAddressCredentials")}</p>
            <FieldGroup label="API-Key">
              <Input required autoComplete="off" spellCheck={false} value={apiKey} onChange={(e) => setApiKey(e.target.value)} />
            </FieldGroup>
            <FieldGroup label="API-Secret">
              <Input required type="password" autoComplete="new-password" value={apiSecret} onChange={(e) => setApiSecret(e.target.value)} />
            </FieldGroup>
          </div>
        )}
        <FieldGroup label={t("hosts.clusterOptional")}>
          <Input
            value={clusterName}
            onChange={(e) => setClusterName(e.target.value)}
            placeholder={t("hosts.clusterShortPlaceholder")}
          />
        </FieldGroup>
        <FieldGroup label={t("hosts.policyGroupOptional")}>
          <Select value={hierarchyGroupId} onChange={(e) => setHierarchyGroupId(e.target.value)}>
            <option value="">{t("hosts.none")}</option>
            {hierarchyGroups.map((g) => (
              <option key={g.id} value={g.id}>{g.name}</option>
            ))}
          </Select>
        </FieldGroup>
        <TlsPinControl baseUrl={host.base_url} currentFingerprint={host.tls_fingerprint} value={pin} onChange={setPin} />
        <label className="flex items-center gap-2 text-sm text-slate-600">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          {t("hosts.active")}
        </label>
        {error && <p className="text-sm text-red-600">{error}</p>}
        <div className="flex justify-end gap-2 pt-2">
          <Button type="button" variant="ghost" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button type="submit" variant="secondary" disabled={saving || !changed} loading={saving}>
            {saving ? t("hosts.saving") : t("common.save")}
          </Button>
        </div>
      </form>
    </Modal>
  );
}
