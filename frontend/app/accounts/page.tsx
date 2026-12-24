"use client";

import { Plus, UserCog } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { AccountForm } from "@/components/accounts/AccountForm";
import { AccountsHeader } from "@/components/accounts/AccountsHeader";
import { FwHostChips, FwStateBadge } from "@/components/accounts/FwBadges";
import { ApprovalBadge } from "@/components/ApprovalRequestDialog";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Column, DataTable } from "@/components/ui/DataTable";
import { EmptyState } from "@/components/ui/EmptyState";
import { FilterBar } from "@/components/ui/FilterBar";
import { Loading } from "@/components/ui/Loading";
import { WriteLockNote } from "@/components/ui/WriteLock";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { api, DeviceGroup, Host } from "@/lib/api";
import { FwAccount, FwGroup, FwWorkflowState } from "@/lib/fwAccounts";
import { usePermitted } from "@/lib/usePermissions";
import { useReadOnlyFor } from "@/lib/useReadOnly";

const STATES: FwWorkflowState[] = ["attention", "pending", "cleanup", "unassigned", "disabled", "draft", "drift", "synced", "removing"];

/** Firewall accounts (1.47, B-2a): the users ON the firewalls, kept centrally by name. Same flow as an alias: draft, preview, rollout with an automatic way back, confirm. */
export default function AccountsPage() {
  const { t, errorMessage } = useLanguage();
  const lacksRead = useMissingPermission("hosts.accounts");
  const mayRead = usePermitted("hosts.accounts");
  const lacksWrite = useMissingPermission("accounts.write");
  const readOnly = useReadOnlyFor("accounts.write");
  const router = useRouter();
  const [accounts, setAccounts] = useState<FwAccount[] | null>(null);
  const [hosts, setHosts] = useState<Host[]>([]);
  const [deviceGroups, setDeviceGroups] = useState<DeviceGroup[]>([]);
  const [fwGroups, setFwGroups] = useState<FwGroup[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [query, setQuery] = useState("");
  const [state, setState] = useState("");

  async function load() {
    try {
      const [list, hostList, groupList, fwGroupList] = await Promise.all([api.listFwAccounts(), api.listHosts(), api.listGroups(), api.listFwGroups()]);
      setAccounts(list); setHosts(hostList); setDeviceGroups(groupList); setFwGroups(fwGroupList); setError(null);
    } catch (e) { setError(errorMessage(e, "accounts.loadFailed")); }
  }
  useEffect(() => {
    if (mayRead !== true) return;       // unknown yet, or not held: nothing is asked (the server would only answer 403)
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mayRead]);

  const visible = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return (accounts ?? []).filter((a) => (!state || a.workflow_state === state) && (!needle || a.username.toLowerCase().includes(needle) || a.full_name.toLowerCase().includes(needle)));
  }, [accounts, query, state]);

  const columns: Column<FwAccount>[] = [
    {
      key: "username", header: t("accounts.list.username"), priority: "primary", isTitle: true, sortable: true, sortValue: (a) => a.username.toLowerCase(),
      cell: (a) => (
        <span className="flex flex-wrap items-center gap-2">
          <Link href={`/accounts/${a.id}`} className="break-all font-medium text-brand-600 hover:underline">{a.username}</Link>
          <ApprovalBadge kind="fw_account" id={a.id} />
        </span>
      ),
    },
    { key: "full_name", header: t("accounts.list.fullName"), priority: "high", sortable: true, sortValue: (a) => a.full_name.toLowerCase(), cell: (a) => <span className="break-words">{a.full_name || "—"}</span> },
    { key: "state", header: t("accounts.list.state"), priority: "high", cell: (a) => (
      <span className="flex flex-wrap items-center gap-1.5">
        <FwStateBadge state={a.workflow_state} />
        {a.disabled && <Badge tone="neutral">{t("accounts.list.disabled")}</Badge>}
        {a.ensure === "absent" && a.workflow_state !== "removing" && <Badge tone="warning">{t("accounts.list.wantedAbsent")}</Badge>}
        {a.needs_review && <Badge tone="warning">{t("accounts.list.needsReview")}</Badge>}
      </span>
    ) },
    { key: "targets", header: t("accounts.list.targets"), priority: "medium", sortable: true, sortValue: (a) => a.workflow_counts.targets,
      cell: (a) => t("rules.targets", { active: a.workflow_counts.active_targets, total: a.workflow_counts.targets }) },
    { key: "rights", header: t("accounts.list.rights"), priority: "medium", sortable: true, sortValue: (a) => a.privileges.length,
      cell: (a) => (
        <span className="flex flex-wrap items-center gap-1.5">
          <span>{t("accounts.list.rightsCount", { count: a.privileges.length })}</span>
          {a.admin_group && <Badge tone="warning">{t("accounts.list.adminGroup")}</Badge>}
        </span>
      ) },
    { key: "firewalls", header: t("accounts.list.firewalls"), priority: "low", cell: (a) => <FwHostChips deployments={a.deployments} /> },
  ];

  return (
    <div>
      <AccountsHeader
        current="accounts"
        title={t("accounts.title")}
        info={t("accounts.subtitle")}
        actions={!lacksRead && (
          <PermissionLock missing={lacksWrite} text={t("accounts.lock.write")}>
            <Button onClick={() => setCreating(true)} disabled={readOnly || !!lacksWrite}><Plus size={16} />{t("accounts.new")}</Button>
          </PermissionLock>
        )}
      />
      {!lacksRead && <WriteLockNote permission="accounts.write" what={t("permissionLock.what.accounts")} />}
      {lacksRead ? (
        <Card className="p-6"><p role="status" className="text-sm text-slate-600">{t("accounts.lock.read")}</p></Card>
      ) : (
        <Card className="space-y-4 p-5">
          {error && <div><p role="alert" className="text-sm text-red-600">{error}</p><Button variant="ghost" onClick={load}>{t("rules.retry")}</Button></div>}
          {accounts === null && !error && <Loading>{t("common.loading")}</Loading>}
          {accounts !== null && accounts.length > 0 && (
            <FilterBar
              search={{ value: query, onChange: setQuery, placeholder: t("accounts.list.search"), label: t("accounts.list.search") }}
              filters={[{ key: "state", label: t("accounts.list.state"), value: state, onChange: setState, allLabel: t("accounts.list.allStates"), options: STATES.map((s) => ({ value: s, label: t(`accounts.state.${s}`) })) }]}
              onReset={() => { setQuery(""); setState(""); }}
            />
          )}
          {accounts !== null && accounts.length === 0 && (
            <EmptyState icon={UserCog} title={t("accounts.none")} description={t("accounts.noneHint")}
              action={<PermissionLock missing={lacksWrite} text={t("accounts.lock.write")}><Button disabled={readOnly || !!lacksWrite} onClick={() => setCreating(true)}>{t("accounts.createFirst")}</Button></PermissionLock>} />
          )}
          {accounts !== null && accounts.length > 0 && (
            <DataTable
              label={t("accounts.title")}
              rows={visible}
              rowKey={(a) => a.id}
              columns={columns}
              bare
              empty={<p className="py-6 text-center text-sm text-slate-500">{t("accounts.list.noMatch")}</p>}
            />
          )}
        </Card>
      )}
      {creating && (
        <AccountForm account={null} hosts={hosts} deviceGroups={deviceGroups} fwGroups={fwGroups} onClose={() => setCreating(false)}
          onSaved={(saved) => { setCreating(false); router.push(`/accounts/${saved.id}`); }} />
      )}
    </div>
  );
}
