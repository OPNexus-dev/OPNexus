"use client";

import { Button } from "@/components/ui/Button";
import { ConflictNotice } from "@/components/ui/ConflictNotice";
import { Input, Select } from "@/components/ui/Field";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { InfoTip } from "@/components/ui/Tooltip";
import { useToast } from "@/components/ui/Toast";
import { api, GitExportAuth, GitExportSettings } from "@/lib/api";
import { useLanguage } from "@/components/LanguageProvider";
import { useEditConflict } from "@/lib/editConflict";
import { useDirty } from "@/lib/useDirty";
import { useUnsavedGuard } from "@/lib/unsavedGuard";
import { useEffect, useState } from "react";

const ERROR_CODES = ["unreadable", "secret_found", "commit_failed", "git_missing", "repo_unavailable", "push_auth", "push_rejected", "push_network", "push_failed"];

/**
 * Git export of the backups (1.47, A-11): the cleaned configuration of every firewall in a Git repository on this server, optionally pushed to a remote.
 * Off by default, administrators only: renders nothing for an account that may not read the settings. The access token and the SSH key are write-only.
 */
export function GitExportSection() {
  const { t, errorMessage, locale } = useLanguage();
  const toast = useToast();
  const lacksWrite = useMissingPermission("backups.settings");
  const [cfg, setCfg] = useState<GitExportSettings | null>(null);
  const [hidden, setHidden] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState<"save" | "run" | null>(null);
  const { conflict, capture, clear } = useEditConflict();
  const [enabled, setEnabled] = useState(false);
  const [remote, setRemote] = useState("");
  const [branch, setBranch] = useState("main");
  const [auth, setAuth] = useState<GitExportAuth>("none");
  const [user, setUser] = useState("");
  const [token, setToken] = useState("");
  const [sshKey, setSshKey] = useState("");

  // Nothing to save while the form equals the stored settings (secrets are write-only: typing one counts as a change).
  const dirty = useDirty({ enabled, remote, branch, auth, user, token, sshKey }, cfg);
  useUnsavedGuard(dirty);

  function apply(d: GitExportSettings) {
    clear();
    setCfg(d);
    setEnabled(d.enabled);
    setRemote(d.remote_url ?? "");
    setBranch(d.remote_branch);
    setAuth(d.auth_kind);
    setUser(d.auth_user ?? "");
    setToken("");
    setSshKey("");
  }

  useEffect(() => {
    api.getGitExport().then(apply).catch(() => setHidden(true));
  }, []);

  if (hidden) return null;

  async function save() {
    setBusy("save");
    setError("");
    try {
      const saved = await api.updateGitExport({
        enabled, remote_url: remote.trim(), remote_branch: branch.trim(), auth_kind: auth, auth_user: user.trim(),
        ...(token ? { token } : {}), ...(sshKey ? { ssh_key: sshKey } : {}),
        ...(cfg?.version ? { expected_version: cfg.version } : {}),
      });
      apply(saved);
      toast.show(t("gitExport.saved"), "success");
      if (saved.credentials_cleared) toast.show(t("gitExport.credentialsCleared"), "danger", 15000);
      return true;
    } catch (err) {
      if (!capture(err)) setError(errorMessage(err, "common.saveFailed"));
      return false;
    } finally {
      setBusy(null);
    }
  }

  async function runNow() {
    setBusy("run");
    setError("");
    try {
      const r = await api.runGitExport();
      const ran = t("gitExport.ran", { committed: r.committed, failed: r.failed });
      toast.show(r.push_error ? `${ran}. ${codeText(r.push_error)}` : ran, r.failed || r.push_error || r.error ? "danger" : "success");
      apply(await api.getGitExport());
    } catch (err) {
      setError(errorMessage(err, "common.saveFailed"));
    } finally {
      setBusy(null);
    }
  }

  const stamp = (iso: string | null) => (iso ? new Date(iso).toLocaleString(locale) : "-");
  const codeText = (code: string | null) => (code ? t(ERROR_CODES.includes(code) ? `gitExport.error.${code}` : "gitExport.error.unknown") : "");
  const label = (key: string) => <span className="mb-1 block font-medium text-slate-700">{t(key)}</span>;
  const runError = cfg?.last_error ?? null;

  return (
    <section id="git-export" className="scroll-mt-4 space-y-4 rounded-xl border border-slate-200 bg-white p-5">
      <h2 className="flex items-center gap-2 text-lg font-medium">
        {t("gitExport.title")}
        <InfoTip text={t("gitExport.intro")} />
      </h2>
      <form onSubmit={(e) => { e.preventDefault(); void save(); }} className="space-y-4">
        <div className="space-y-3 rounded-lg border border-slate-100 p-4">
          <label className="flex items-center gap-2 text-sm font-medium">
            <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
            {t("gitExport.enabled")}
          </label>
          {cfg && !cfg.git_available && <p role="alert" className="text-sm text-red-700">{t("gitExport.gitMissing")}</p>}
          <fieldset disabled={!enabled} className="space-y-3 disabled:opacity-50">
            <div className="grid grid-cols-6 gap-3">
              <label className="col-span-4 block text-sm">
                <span className="mb-1 block font-medium text-slate-700">
                  {t("gitExport.remote")}
                  <InfoTip text={t("gitExport.remoteHint")} className="ml-1 align-middle" />
                </span>
                <Input value={remote} onChange={(e) => setRemote(e.target.value)} placeholder="https://git.example.com/team/firewalls.git" autoComplete="off" spellCheck={false} />
              </label>
              <label className="col-span-2 block text-sm">{label("gitExport.branch")}<Input value={branch} onChange={(e) => setBranch(e.target.value)} spellCheck={false} /></label>
              <label className="col-span-2 block text-sm">
                {label("gitExport.auth")}
                <Select value={auth} onChange={(e) => setAuth(e.target.value as GitExportAuth)}>
                  <option value="none">{t("gitExport.authNone")}</option>
                  <option value="token">{t("gitExport.authToken")}</option>
                  <option value="ssh_key">{t("gitExport.authKey")}</option>
                </Select>
              </label>
              {auth === "token" && (
                <>
                  <label className="col-span-2 block text-sm">{label("gitExport.user")}<Input value={user} onChange={(e) => setUser(e.target.value)} autoComplete="off" /></label>
                  <label className="col-span-2 block text-sm">
                    <span className="mb-1 block font-medium text-slate-700">{t("gitExport.token", { state: cfg?.token_set ? t("auditExport.isSet") : t("auditExport.notSet") })}</span>
                    <Input type="password" value={token} onChange={(e) => setToken(e.target.value)} placeholder={cfg?.token_set ? t("auditExport.keep") : ""} autoComplete="new-password" />
                  </label>
                </>
              )}
              {auth === "ssh_key" && (
                <label className="col-span-6 block text-sm">
                  <span className="mb-1 block font-medium text-slate-700">
                    {t("gitExport.sshKey", { state: cfg?.ssh_key_set ? t("auditExport.isSet") : t("auditExport.notSet") })}
                    <InfoTip text={t("gitExport.secretHint")} className="ml-1 align-middle" />
                  </span>
                  <textarea
                    value={sshKey} onChange={(e) => setSshKey(e.target.value)} rows={4} autoComplete="off" spellCheck={false}
                    placeholder={cfg?.ssh_key_set ? t("auditExport.keep") : "-----BEGIN OPENSSH PRIVATE KEY-----"}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 shadow-sm focus:border-brand-500 focus:outline-none focus:ring-1 focus:ring-brand-500"
                  />
                </label>
              )}
            </div>
          </fieldset>
        </div>

        {cfg && (
          <div className="space-y-2 text-sm text-slate-600" data-testid="git-export-status">
            <p>{cfg.last_run_at ? t("gitExport.lastRun", { when: stamp(cfg.last_run_at), n: cfg.last_commits }) : t("gitExport.neverRun")}</p>
            {runError && <p role="alert" className="text-red-700">{codeText(runError)}</p>}
            {cfg.last_push_error && <p role="alert" className="text-red-700">{codeText(cfg.last_push_error)}</p>}
            {!cfg.last_push_error && cfg.last_push_at && <p>{t("gitExport.pushedAt", { when: stamp(cfg.last_push_at) })}{cfg.push_pending ? ` ${t("gitExport.pushPending")}` : ""}</p>}
            {cfg.enabled && cfg.hosts.length > 0 && (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="text-xs uppercase text-slate-500">
                    <tr><th className="py-1 pr-3 font-medium">{t("gitExport.col.host")}</th><th className="py-1 pr-3 font-medium">{t("gitExport.col.commit")}</th><th className="py-1 pr-3 font-medium">{t("gitExport.col.when")}</th><th className="py-1 font-medium">{t("gitExport.col.state")}</th></tr>
                  </thead>
                  <tbody>
                    {cfg.hosts.map((h) => (
                      <tr key={h.host_id} className="border-t border-slate-100">
                        <td className="py-1 pr-3">{h.host_name}</td>
                        <td className="py-1 pr-3 font-mono text-xs">{h.last_commit ?? "-"}</td>
                        <td className="py-1 pr-3">{stamp(h.last_commit_at)}</td>
                        <td className="py-1">{h.last_error ? <span className="text-red-700">{codeText(h.last_error)}</span> : h.last_run_at ? t("gitExport.stateOk") : t("gitExport.stateWaiting")}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
        {conflict && <ConflictNotice conflict={conflict} onReload={async () => { setError(""); apply(await api.getGitExport()); }} />}
        {busy === "run" && <p role="status" className="text-sm text-slate-600" data-testid="git-working">{t("gitExport.working")}</p>}
        {!busy && cfg && (!cfg.enabled || dirty) && <p className="text-xs text-slate-500" data-testid="git-run-hint">{t(!cfg.enabled ? "gitExport.runNowOff" : "gitExport.runNowDirty")}</p>}
        <div className="flex flex-wrap gap-2">
          <PermissionLock missing={lacksWrite} text={t("gitExport.needsAdmin")}>
            <Button type="submit" disabled={busy !== null || !cfg || !dirty || !!lacksWrite} loading={busy === "save"}>{t("common.save")}</Button>
          </PermissionLock>
          <PermissionLock missing={lacksWrite} text={t("gitExport.needsAdmin")}>
            <Button type="button" variant="ghost" disabled={busy !== null || !cfg || !cfg.enabled || dirty || !!lacksWrite} loading={busy === "run"} onClick={runNow}>{t("gitExport.runNow")}</Button>
          </PermissionLock>
        </div>
      </form>
    </section>
  );
}
