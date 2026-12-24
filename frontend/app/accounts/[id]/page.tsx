"use client";

import { Pencil, Trash2 } from "lucide-react";
import { useParams, useRouter } from "next/navigation";
import { ReactNode, useCallback, useEffect, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { AccountApiKeysPanel } from "@/components/accounts/AccountApiKeysPanel";
import { AccountForm } from "@/components/accounts/AccountForm";
import { AccountLoginPanel } from "@/components/accounts/AccountLoginPanel";
import { FwHostChips, FwStateBadge } from "@/components/accounts/FwBadges";
import { FwRevisions } from "@/components/accounts/FwRevisions";
import { FwRolloutPanel } from "@/components/accounts/FwRolloutPanel";
import { ApprovalBadge } from "@/components/ApprovalRequestDialog";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { useConfirm } from "@/components/ui/Confirm";
import { Loading } from "@/components/ui/Loading";
import { PageHeader } from "@/components/ui/PageHeader";
import { WriteLockNote } from "@/components/ui/WriteLock";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { Tabs } from "@/components/ui/Tabs";
import { Tooltip } from "@/components/ui/Tooltip";
import { useToast } from "@/components/ui/Toast";
import { api, DeviceGroup, Host } from "@/lib/api";
import { FwAccount, FwAccountInput, FwGroup } from "@/lib/fwAccounts";
import { usePermitted } from "@/lib/usePermissions";
import { useReadOnlyFor } from "@/lib/useReadOnly";

type Section = "overview" | "rights" | "login" | "keys" | "history" | "rollout";
const SECTIONS: Section[] = ["overview", "rights", "login", "keys", "history", "rollout"];

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (<><dt className="text-slate-500">{label}</dt><dd className="min-w-0 break-words">{children}</dd></>);
}

/** One firewall account: master data, rights and groups, sign-in facts, API keys, history and the rollout. Every change to a firewall happens in the rollout (or an explicit action with its own confirmation). */
export default function FwAccountPage() {
  const { t, errorMessage, locale } = useLanguage();
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const confirmAction = useConfirm();
  const toast = useToast();
  const lacksRead = useMissingPermission("hosts.accounts");
  const mayRead = usePermitted("hosts.accounts");
  const lacksWrite = useMissingPermission("accounts.write");
  const readOnly = useReadOnlyFor("accounts.write");
  const [account, setAccount] = useState<FwAccount | null>(null);
  const [hosts, setHosts] = useState<Host[]>([]);
  const [deviceGroups, setDeviceGroups] = useState<DeviceGroup[]>([]);
  const [fwGroups, setFwGroups] = useState<FwGroup[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [section, setSection] = useState<Section>("overview");
  const [editor, setEditor] = useState<{ restored?: FwAccountInput } | null>(null);

  const reload = useCallback(async () => {
    try { setAccount(await api.getFwAccount(id)); setError(null); }
    catch (e) { setError(errorMessage(e, "accounts.loadFailed")); }
  }, [id, errorMessage]);

  useEffect(() => {
    if (mayRead !== true) return;
    reload();
    Promise.all([api.listHosts(), api.listGroups(), api.listFwGroups()])
      .then(([h, g, f]) => { setHosts(h); setDeviceGroups(g); setFwGroups(f); })
      .catch((e) => setError(errorMessage(e, "accounts.loadFailed")));
  }, [mayRead, reload, errorMessage]);

  async function remove() {
    if (!account || !(await confirmAction(t("accounts.detail.deleteConfirm", { name: account.username }), { danger: true }))) return;
    try { await api.deleteFwAccount(account.id); toast.show(t("accounts.detail.deleted", { name: account.username }), "success"); router.push("/accounts"); }
    catch (e) { setError(errorMessage(e, "common.deleteFailed")); }
  }

  const hostName = (hid: string) => hosts.find((h) => h.id === hid)?.name ?? hid.slice(0, 8);
  const groupName = (gid: string) => fwGroups.find((g) => g.id === gid)?.name ?? gid.slice(0, 8);
  const busyChange = !!account?.deployments.some((d) => ["pending", "revert_failed"].includes(d.status));
  const day = (value: string | null) => (value ? new Date(value).toLocaleDateString(locale) : "—");

  if (lacksRead) {
    return <div><PageHeader title={t("accounts.title")} back={{ href: "/accounts", label: t("accounts.detail.back") }} /><Card className="p-6"><p role="status" className="text-sm text-slate-600">{t("accounts.lock.read")}</p></Card></div>;
  }
  if (!account) {
    return (
      <div>
        <PageHeader title={t("accounts.title")} back={{ href: "/accounts", label: t("accounts.detail.back") }} />
        {error ? <p role="alert" className="text-sm text-red-600">{error}</p> : <Loading>{t("common.loading")}</Loading>}
      </div>
    );
  }

  // Why the account cannot be deleted yet: it is still on firewalls. Once the draft is set to "Remove from the firewalls" the first step is done, only the roll-out is left (RV18a, B6).
  const deleteBlockedText = account.ensure === "absent" ? t("accounts.detail.deleteAfterRemoval", { count: account.deployments.length }) : t("accounts.detail.deleteBlocked", { count: account.deployments.length });
  const writeButtons = (
    <>
      <PermissionLock missing={lacksWrite} text={t("accounts.lock.write")}>
        <Button variant="outline" onClick={() => setEditor({})} disabled={readOnly || !!lacksWrite || busyChange}><Pencil size={14} />{t("rules.edit")}</Button>
      </PermissionLock>
      <PermissionLock missing={lacksWrite} text={t("accounts.lock.write")}>
        <Tooltip content={account.deployments.length > 0 ? deleteBlockedText : null} focusable={account.deployments.length > 0}>
          <Button variant="dangerSubtle" onClick={remove} disabled={readOnly || !!lacksWrite || account.deployments.length > 0}><Trash2 size={14} />{t("accounts.detail.delete")}</Button>
        </Tooltip>
      </PermissionLock>
    </>
  );

  return (
    <div>
      <PageHeader
        title={account.username}
        back={{ href: "/accounts", label: t("accounts.detail.back") }}
        meta={<span className="flex flex-wrap items-center gap-2">{account.full_name && <span className="break-words">{account.full_name}</span>}<FwStateBadge state={account.workflow_state} />{account.needs_review && <Badge tone="warning">{t("accounts.list.needsReview")}</Badge>}<ApprovalBadge kind="fw_account" id={account.id} /></span>}
        actions={writeButtons}
        tabs={<Tabs active={section} onChange={(k) => setSection(k as Section)} items={SECTIONS.map((s) => ({ key: s, label: t(`accounts.detail.sections.${s}`) }))} />}
      />
      <WriteLockNote permission="accounts.write" what={t("permissionLock.what.accounts")} />
      {error && <p role="alert" className="mb-3 text-sm text-red-600">{error}</p>}
      {!lacksWrite && !readOnly && account.deployments.length > 0 && <p className="mb-3 text-xs text-slate-500">{deleteBlockedText}</p>}
      {!lacksWrite && !readOnly && busyChange && <p className="mb-3 text-xs text-slate-500">{t("accounts.detail.busyNote")}</p>}
      {account.needs_review && <p role="note" className="mb-4 rounded-lg bg-flame-50 p-3 text-sm text-flame-800">{t("accounts.detail.reviewNote")}</p>}

      <Card className="p-5" role="tabpanel" aria-label={t(`accounts.detail.sections.${section}`)}>
        {section === "overview" && (
          <div className="space-y-5">
            <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[max-content_1fr]">
              <Fact label={t("accounts.form.username")}><span className="break-all">{account.username}</span></Fact>
              <Fact label={t("accounts.form.fullName")}>{account.full_name || "—"}</Fact>
              <Fact label={t("accounts.form.email")}>{account.email || "—"}</Fact>
              <Fact label={t("accounts.form.comment")}>{account.comment || "—"}</Fact>
              <Fact label={t("accounts.detail.status")}>{account.disabled ? t("accounts.detail.disabledYes") : t("accounts.detail.disabledNo")}</Fact>
              <Fact label={t("accounts.form.expires")}>{day(account.expires)}</Fact>
              <Fact label={t("accounts.form.shell")}>{account.shell || "—"}</Fact>
              <Fact label={t("accounts.form.wanted")}>{account.ensure === "absent" ? t("accounts.form.wantedAbsent") : t("accounts.form.wantedPresent")}</Fact>
              <Fact label={t("accounts.list.targets")}>
                <span className="flex flex-wrap gap-1.5">
                  {account.target_group_ids.map((gid) => <Badge key={gid} tone="info">{t("rules.groupTag", { name: deviceGroups.find((g) => g.id === gid)?.name ?? gid.slice(0, 8) })}</Badge>)}
                  {account.target_host_ids.map((hid) => <Badge key={hid} tone="neutral">{hostName(hid)}</Badge>)}
                  {account.target_host_ids.length + account.target_group_ids.length === 0 && "—"}
                </span>
              </Fact>
              <Fact label={t("accounts.list.firewalls")}><FwHostChips deployments={account.deployments} /></Fact>
              <Fact label={t("accounts.detail.updated")}>{new Date(account.updated_at).toLocaleString(locale)}</Fact>
            </dl>
          </div>
        )}
        {section === "rights" && (
          <div className="space-y-4 text-sm">
            <div>
              <h3 className="mb-2 font-medium text-slate-700">{t("accounts.rights.label")}</h3>
              {account.privileges.length === 0 ? <p className="text-slate-500">{t("accounts.rights.none")}</p> : (
                <ul className="flex flex-wrap gap-1.5">{account.privileges.map((p) => <li key={p}><Badge tone="info" className="break-all">{p}</Badge></li>)}</ul>
              )}
            </div>
            <div>
              <h3 className="mb-2 font-medium text-slate-700">{t("accounts.form.groups")}</h3>
              <p className="mb-2 flex items-center gap-2">
                {account.admin_group ? <Badge tone="warning">{t("accounts.detail.inAdminGroup")}</Badge> : <span className="text-slate-500">{t("accounts.detail.notInAdminGroup")}</span>}
              </p>
              {account.group_ids.length === 0 ? <p className="text-slate-500">{t("accounts.detail.noGroups")}</p> : (
                <ul className="flex flex-wrap gap-1.5">{account.group_ids.map((gid) => <li key={gid}><Badge tone="neutral" className="break-all">{groupName(gid)}</Badge></li>)}</ul>
              )}
              <p className="mt-2 text-xs text-slate-500">{account.memberships_managed ? t("accounts.detail.membershipsManaged") : t("accounts.detail.membershipsNotManaged")}</p>
            </div>
          </div>
        )}
        {section === "login" && <AccountLoginPanel account={account} onChanged={reload} />}
        {section === "keys" && <AccountApiKeysPanel account={account} onChanged={reload} />}
        {section === "history" && (
          <FwRevisions kind="account" id={account.id} reloadKey={account.updated_at} disabled={busyChange || !!lacksWrite || readOnly}
            onRestoreAccount={(snapshot) => setEditor({ restored: snapshot })} />
        )}
        {section === "rollout" && <FwRolloutPanel kind="account" object={account} onChanged={reload} />}
      </Card>

      {editor && (
        <AccountForm account={account} restored={editor.restored} hosts={hosts} deviceGroups={deviceGroups} fwGroups={fwGroups} onClose={() => setEditor(null)}
          onSaved={(saved) => { setEditor(null); setAccount(saved); }} />
      )}
    </div>
  );
}
