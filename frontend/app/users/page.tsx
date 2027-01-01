"use client";

import { LoadError } from "@/components/ui/LoadError";
import { useChanged } from "@/lib/useDirty";
import { useEditConflict } from "@/lib/editConflict";
import { ConflictNotice } from "@/components/ui/ConflictNotice";
import { DataTable } from "@/components/ui/DataTable";
import { PageHeader } from "@/components/ui/PageHeader";
import { AreaNav } from "@/components/AreaNav";
import { useConfirm } from "@/components/ui/Confirm";
import { InfoTip, Tooltip } from "@/components/ui/Tooltip";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { FieldGroup, Input, Select } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { Skeleton } from "@/components/ui/Skeleton";
import { useToast } from "@/components/ui/Toast";
import { api, RoleInfo, User, UserRole } from "@/lib/api";
import { roleLabel } from "@/lib/roles";
import { useLanguage } from "@/components/LanguageProvider";
import { useCan } from "@/lib/usePermissions";
import { Pencil, Plus, ShieldCheck, ShieldOff, Trash2 } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { FormError } from "@/components/ui/FormError";

function RoleBadge({ role, roles }: { role: UserRole; roles: RoleInfo[] }) {
  const { t } = useLanguage();
  const info = roles.find((r) => r.key === role) ?? { key: role, name: role };
  return <Badge tone={role === "admin" ? "info" : role === "operator" ? "accent" : "neutral"}>{roleLabel(info, t)}</Badge>;
}

/** Every role there is, the built-in ones first (the server sorts them so). Before the list is known: the three built-in roles. */
function RoleOptions({ roles }: { roles: RoleInfo[] }) {
  const { t } = useLanguage();
  const list = roles.length > 0 ? roles : (["read_only", "operator", "admin"] as const).map((key) => ({ key, name: key }));
  return <>{list.map((r) => <option key={r.key} value={r.key}>{roleLabel(r, t)}</option>)}</>;
}

export default function UsersPage() {
  const { t, errorMessage, locale } = useLanguage();
  const confirmAction = useConfirm();
  const readOnly = !useCan("users.manage");
  const [roles, setRoles] = useState<RoleInfo[]>([]);
  const toast = useToast();
  const [users, setUsers] = useState<User[] | null>(null);
  const [ownUsername, setOwnUsername] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [showCreate, setShowCreate] = useState(false);
  const [editing, setEditing] = useState<User | null>(null);
  const [editRound, setEditRound] = useState(0);   // bumped by "reload" after a conflict: the dialog starts over from the current account

  async function load() {
    try {
      const [userList, me, roleList] = await Promise.all([api.listUsers(), api.me(), api.listRoles().catch(() => [] as RoleInfo[])]);
      setUsers(userList);
      setRoles(roleList);
      setOwnUsername(me.username ?? null);
      setError(null);
    } catch (e) {
      setError(errorMessage(e, "users.loadFailed"));
    }
  }

  useEffect(() => {
    load();
  }, []);

  /** After a conflict: the account as it is now (the dialog then reopens filled from it). */
  async function reloadEditing(id: string) {
    const list = await api.listUsers();
    setUsers(list);
    const fresh = list.find((u) => u.id === id);
    if (!fresh) throw new Error(t("editConflict.gone"));
    setEditing(fresh);
    setEditRound((n) => n + 1);
  }

  async function handleReset2fa(user: User) {
    if (!(await confirmAction(t("twofa.resetConfirm", { name: user.username }), { danger: true }))) return;
    try {
      await api.resetUserTwoFactor(user.id);
      await load();
      toast.show(t("twofa.resetDone", { name: user.username }), "success");
    } catch (e) {
      setError(errorMessage(e, "common.saveFailed"));
    }
  }

  async function handleDelete(user: User) {
    if (!(await confirmAction(t("users.deleteConfirm", { name: user.username }), { danger: true }))) return;
    try {
      await api.deleteUser(user.id);
      await load();
      toast.show(t("users.deleted", { name: user.username }), "success");
    } catch (e) {
      setError(errorMessage(e, "common.deleteFailed"));
    }
  }

  return (
    <fieldset disabled={readOnly} className="contents">
    <div>
      <PageHeader
        title={t("users.title")}
        info={t("users.intro")}
        tabs={<AreaNav area="users" active="users" />}
        actions={
          <Button onClick={() => setShowCreate(true)}>
            <Plus size={16} />
            {t("users.new")}
          </Button>
        }
      />

      {error && <LoadError message={error} onRetry={() => void load()} />}

      {users === null && !error && <Card className="space-y-3 p-5" aria-busy="true">{[0, 1].map((i) => <Skeleton key={i} className="h-5 w-full" />)}</Card>}
      {users && (
        <DataTable
          label={t("users.title")}
          rows={users}
          rowKey={(user) => user.id}
          columns={[
            {
              key: "username", header: t("users.colUsername"), priority: "primary", isTitle: true,
              cell: (user) => (<span className="flex min-w-0 items-baseline"><span className="block max-w-[16rem] truncate" title={user.username}>{user.username}</span>{user.username === ownUsername && <span className="ml-2 shrink-0 text-xs font-normal text-slate-400">{t("users.you")}</span>}</span>),
            },
            {
              key: "role", header: t("users.colRole"), priority: "primary",
              cell: (user) => (
                <span className="inline-flex flex-wrap items-center gap-1.5">
                  <RoleBadge role={user.role} roles={roles} />
                  {user.auth_source === "oidc" && <Tooltip content={t("users.ssoTip")} focusable><Badge tone="neutral">SSO</Badge></Tooltip>}
                  {user.totp_enabled && <Tooltip content={t("twofa.userOnTip")} focusable><Badge tone="success"><ShieldCheck size={12} />2FA</Badge></Tooltip>}
                </span>
              ),
            },
            { key: "created", header: t("users.colCreated"), priority: "medium", className: "text-slate-500", cell: (user) => new Date(user.created_at).toLocaleDateString(locale) },
            { key: "lastLogin", header: t("users.colLastLogin"), priority: "high", className: "text-slate-500", cell: (user) => (user.last_login_at ? new Date(user.last_login_at).toLocaleString(locale) : <span className="text-slate-300">—</span>) },
          ]}
          actions={(user) => {
            const isSelf = user.username === ownUsername;
            return [
              { key: "edit", label: t("rules.edit"), icon: Pencil, disabled: user.auth_source === "oidc", onSelect: () => setEditing(user) },
              ...(user.totp_enabled && !isSelf ? [{ key: "reset2fa", label: t("twofa.reset"), icon: ShieldOff, onSelect: () => handleReset2fa(user) }] : []),
              { key: "delete", label: t("rules.delete"), icon: Trash2, tone: "danger" as const, disabled: isSelf, onSelect: () => handleDelete(user) },
            ];
          }}
        />
      )}

      {showCreate && (
        <CreateUserModal
          roles={roles}
          onClose={() => setShowCreate(false)}
          onCreated={async () => {
            setShowCreate(false);
            await load();
            toast.show(t("users.created"), "success");
          }}
        />
      )}

      {editing && (
        <EditUserModal
          key={`${editing.id}:${editRound}`}
          user={editing}
          roles={roles}
          onReload={() => reloadEditing(editing.id)}
          onClose={() => setEditing(null)}
          onSaved={async () => {
            setEditing(null);
            await load();
            toast.show(t("users.updated", { name: editing.username }), "success");
          }}
        />
      )}
    </div>
    </fieldset>
  );
}

function CreateUserModal({ roles, onClose, onCreated }: { roles: RoleInfo[]; onClose: () => void; onCreated: () => void }) {
  const { t, errorMessage } = useLanguage();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<UserRole>("read_only");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      await api.createUser({ username, password, role });
      onCreated();
    } catch (err) {
      setError(errorMessage(err, "users.createFailed"));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal title={t("users.new")} onClose={onClose}>
      <form onSubmit={handleSubmit} onChange={() => setError(null)} className="space-y-4">
        <FormError error={error} />
        <FieldGroup label={t("users.colUsername")}>
          <Input required maxLength={32} value={username} onChange={(e) => setUsername(e.target.value)} />
        </FieldGroup>
        <FieldGroup label={t("users.password")}>
          <Input required type="password" minLength={10} maxLength={1024} value={password} onChange={(e) => setPassword(e.target.value)} />
        </FieldGroup>
        <FieldGroup label={t("users.colRole")}>
          <Select value={role} onChange={(e) => setRole(e.target.value)}>
            <RoleOptions roles={roles} />
          </Select>
        </FieldGroup>
        <div className="flex justify-end gap-2 pt-2">
          <Button type="button" variant="ghost" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button type="submit" disabled={saving} loading={saving}>
            {saving ? t("common.saving") : t("users.createUser")}
          </Button>
        </div>
      </form>
    </Modal>
  );
}

function EditUserModal({ user, roles, onClose, onSaved, onReload }: { user: User; roles: RoleInfo[]; onClose: () => void; onSaved: () => void; onReload: () => Promise<void> }) {
  const { t, errorMessage } = useLanguage();
  const [role, setRole] = useState<UserRole>(user.role);
  const [newPassword, setNewPassword] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { conflict, capture } = useEditConflict();
  const changed = useChanged({ role, newPassword });
  // What the server holds after the role was saved: when the password reset fails afterwards, a second "Save" must not send the old version again (RV15a N13: it
  // ended in "changed by someone else") nor the role again.
  const saved = useRef({ role: user.role, version: user.version });

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      if (role !== saved.current.role) {
        const updated = await api.updateUserRole(user.id, role, saved.current.version);
        saved.current = { role, version: updated?.version ?? saved.current.version };
      }
      if (newPassword) {
        await api.resetUserPassword(user.id, newPassword);
      }
      onSaved();
    } catch (err) {
      if (!capture(err)) setError(errorMessage(err, "common.saveFailed"));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal title={t("users.editTitle", { name: user.username })} onClose={onClose}>
      <form onSubmit={handleSubmit} className="space-y-4">
        <FieldGroup label={t("users.colRole")}>
          <Select value={role} onChange={(e) => setRole(e.target.value)}>
            <RoleOptions roles={roles} />
          </Select>
        </FieldGroup>
        <FieldGroup label={t("users.newPassword")}>
          <Input
            type="password"
            minLength={10}
            maxLength={1024}
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            placeholder={t("users.keepPassword")}
          />
        </FieldGroup>
        {error && <p className="text-sm text-red-600">{error}</p>}
        {conflict && <ConflictNotice conflict={conflict} onReload={onReload} />}
        <div className="flex justify-end gap-2 pt-2">
          <Button type="button" variant="ghost" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button type="submit" variant="secondary" disabled={saving || !changed} loading={saving}>
            {saving ? t("common.saving") : t("common.save")}
          </Button>
        </div>
      </form>
    </Modal>
  );
}
