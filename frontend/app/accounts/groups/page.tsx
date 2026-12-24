"use client";

import { History, Pencil, Plus, Rocket, Trash2, Users } from "lucide-react";
import { useEffect, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { AccountsHeader } from "@/components/accounts/AccountsHeader";
import { FwHostChips, FwStateBadge } from "@/components/accounts/FwBadges";
import { FwRevisions } from "@/components/accounts/FwRevisions";
import { FwRolloutPanel } from "@/components/accounts/FwRolloutPanel";
import { GroupForm } from "@/components/accounts/GroupForm";
import { ApprovalBadge } from "@/components/ApprovalRequestDialog";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { useConfirm } from "@/components/ui/Confirm";
import { EmptyState } from "@/components/ui/EmptyState";
import { Loading } from "@/components/ui/Loading";
import { Modal } from "@/components/ui/Modal";
import { WriteLockNote } from "@/components/ui/WriteLock";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { useToast } from "@/components/ui/Toast";
import { api, DeviceGroup, Host } from "@/lib/api";
import { FwGroup, FwGroupInput } from "@/lib/fwAccounts";
import { usePermitted } from "@/lib/usePermissions";
import { useReadOnlyFor } from "@/lib/useReadOnly";

/** Central firewall groups (1.47, B-2a): a set of rights, optionally limited to source networks. Accounts become members on their own page. */
export default function FirewallGroupsPage() {
  const { t, errorMessage } = useLanguage();
  const confirmAction = useConfirm();
  const toast = useToast();
  const lacksRead = useMissingPermission("hosts.accounts");
  const mayRead = usePermitted("hosts.accounts");
  const lacksWrite = useMissingPermission("accounts.write");
  const lacksDeploy = useMissingPermission("accounts.deploy");
  const readOnly = useReadOnlyFor("accounts.write");
  const [groups, setGroups] = useState<FwGroup[] | null>(null);
  const [hosts, setHosts] = useState<Host[]>([]);
  const [deviceGroups, setDeviceGroups] = useState<DeviceGroup[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [editor, setEditor] = useState<{ group: FwGroup | null; restored?: FwGroupInput } | null>(null);
  const [panel, setPanel] = useState<{ id: string; mode: "rollout" | "history" } | null>(null);

  async function load() {
    try {
      const [list, hostList, groupList] = await Promise.all([api.listFwGroups(), api.listHosts(), api.listGroups()]);
      setGroups(list); setHosts(hostList); setDeviceGroups(groupList); setError(null);
    } catch (e) { setError(errorMessage(e, "accounts.groups.loadFailed")); }
  }
  useEffect(() => {
    if (mayRead !== true) return;
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mayRead]);

  async function remove(group: FwGroup) {
    if (!(await confirmAction(t("accounts.groups.deleteConfirm", { name: group.name }), { danger: true }))) return;
    try { await api.deleteFwGroup(group.id); toast.show(t("accounts.groups.deleted", { name: group.name }), "success"); await load(); }
    catch (e) { setError(errorMessage(e, "common.deleteFailed")); }
  }

  async function setWanted(group: FwGroup, wanted: "present" | "absent") {
    try { await api.ensureFwGroup(group.id, wanted); await load(); }
    catch (e) { setError(errorMessage(e, "accounts.saveFailed")); }
  }

  const open = (groups ?? []).find((g) => g.id === panel?.id) ?? null;
  const unused = (g: FwGroup) => g.member_count === 0 && g.deployments.length === 0;
  return (
    <div>
      <AccountsHeader
        current="groups"
        title={t("accounts.groups.title")}
        info={t("accounts.groups.subtitle")}
        actions={!lacksRead && (
          <PermissionLock missing={lacksWrite} text={t("accounts.lock.write")}>
            <Button onClick={() => setEditor({ group: null })} disabled={readOnly || !!lacksWrite}><Plus size={16} />{t("accounts.groups.new")}</Button>
          </PermissionLock>
        )}
      />
      {!lacksRead && <WriteLockNote permission="accounts.write" what={t("permissionLock.what.accounts")} />}
      {lacksRead ? (
        <Card className="p-6"><p role="status" className="text-sm text-slate-600">{t("accounts.lock.read")}</p></Card>
      ) : (
        <Card className="p-5">
          {error && <div className="mb-4"><p role="alert" className="text-sm text-red-600">{error}</p><Button variant="ghost" onClick={load}>{t("rules.retry")}</Button></div>}
          {groups === null && !error && <Loading>{t("common.loading")}</Loading>}
          {groups !== null && groups.length === 0 && (
            <EmptyState icon={Users} title={t("accounts.groups.none")} description={t("accounts.groups.noneHint")}
              action={<PermissionLock missing={lacksWrite} text={t("accounts.lock.write")}><Button disabled={readOnly || !!lacksWrite} onClick={() => setEditor({ group: null })}>{t("accounts.groups.createFirst")}</Button></PermissionLock>} />
          )}
          <ul className="divide-y divide-slate-100">
            {(groups ?? []).map((g) => (
              <li key={g.id} className="py-4 first:pt-0 last:pb-0">
                <div className="flex flex-col items-start justify-between gap-4 sm:flex-row">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="break-all font-medium text-slate-900">{g.name}</h2>
                      <FwStateBadge state={g.workflow_state} />
                      <ApprovalBadge kind="fw_group" id={g.id} />
                      {g.ensure === "absent" && g.workflow_state !== "removing" && <Badge tone="warning">{t("accounts.list.wantedAbsent")}</Badge>}
                      {g.needs_review && <Badge tone="warning">{t("accounts.list.needsReview")}</Badge>}
                    </div>
                    {g.description && <p className="mt-1 break-words text-sm text-slate-600">{g.description}</p>}
                    <p className="mt-2 text-xs text-slate-500">
                      {t("accounts.list.rightsCount", { count: g.privileges.length })} · {t("accounts.groups.memberCount", { count: g.member_count })}
                      {g.source_networks.length > 0 ? ` · ${t("accounts.groups.networksFrom", { networks: g.source_networks.join(", ") })}` : ""}
                      {" · "}{t("rules.targets", { active: g.workflow_counts.active_targets, total: g.workflow_counts.targets })}
                    </p>
                    <div className="mt-2"><FwHostChips deployments={g.deployments} /></div>
                  </div>
                  <div className="flex shrink-0 flex-wrap gap-2">
                    <PermissionLock missing={lacksWrite} text={t("accounts.lock.write")}>
                      <Button variant="outline" onClick={() => setEditor({ group: g })} disabled={readOnly || !!lacksWrite || g.deployments.some((d) => ["pending", "revert_failed"].includes(d.status))}><Pencil size={14} />{t("rules.edit")}</Button>
                    </PermissionLock>
                    <PermissionLock missing={lacksDeploy} text={t("accounts.lock.deploy")}>
                      <Button onClick={() => setPanel({ id: g.id, mode: "rollout" })} disabled={!!lacksDeploy}><Rocket size={14} />{t("rules.reviewPush")}</Button>
                    </PermissionLock>
                    <Button variant="ghost" onClick={() => setPanel({ id: g.id, mode: "history" })} aria-label={t("rules.historyTitle")}><History size={14} /></Button>
                    {g.deployments.length > 0 && (
                      <PermissionLock missing={lacksWrite} text={t("accounts.lock.write")}>
                        <Button variant="ghost" disabled={readOnly || !!lacksWrite} onClick={() => setWanted(g, g.ensure === "absent" ? "present" : "absent")}>{g.ensure === "absent" ? t("accounts.groups.keep") : t("accounts.groups.markRemoval")}</Button>
                      </PermissionLock>
                    )}
                    <PermissionLock missing={lacksWrite} text={t("accounts.lock.write")}>
                      <Button variant="dangerSubtle" onClick={() => remove(g)} disabled={readOnly || !!lacksWrite || !unused(g)} title={unused(g) ? undefined : t("accounts.groups.deleteBlocked")}><Trash2 size={14} />{t("rules.delete")}</Button>
                    </PermissionLock>
                  </div>
                </div>
                {!unused(g) && <p className="mt-2 text-xs text-slate-500">{g.member_count > 0 ? t("accounts.groups.deleteBlockedMembers", { count: g.member_count }) : t("accounts.groups.deleteBlockedDeployed", { count: g.deployments.length })}</p>}
              </li>
            ))}
          </ul>
        </Card>
      )}
      {editor && (
        <GroupForm group={editor.group} restored={editor.restored} hosts={hosts} deviceGroups={deviceGroups} onClose={() => setEditor(null)}
          onSaved={() => { setEditor(null); load(); }} />
      )}
      {open && panel?.mode === "rollout" && (
        <Modal title={t("accounts.groups.rolloutTitle", { name: open.name })} wide onClose={() => setPanel(null)}>
          <FwRolloutPanel kind="group" object={open} onChanged={load} />
        </Modal>
      )}
      {open && panel?.mode === "history" && (
        <Modal title={t("accounts.history.title")} wide onClose={() => setPanel(null)}>
          <p className="mb-3 font-medium text-slate-700">{open.name}</p>
          <FwRevisions kind="group" id={open.id} reloadKey={open.updated_at} disabled={open.deployments.some((d) => ["pending", "revert_failed"].includes(d.status)) || !!lacksWrite}
            onRestoreGroup={(snapshot) => { setPanel(null); setEditor({ group: open, restored: snapshot }); }} />
        </Modal>
      )}
    </div>
  );
}
