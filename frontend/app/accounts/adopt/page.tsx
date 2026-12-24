"use client";

import { Download } from "lucide-react";
import { useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { AccountsHeader } from "@/components/accounts/AccountsHeader";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { useConfirm } from "@/components/ui/Confirm";
import { EmptyState } from "@/components/ui/EmptyState";
import { Select } from "@/components/ui/Field";
import { Loading } from "@/components/ui/Loading";
import { WriteLockNote } from "@/components/ui/WriteLock";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { api, Host } from "@/lib/api";
import { Unmanaged } from "@/lib/fwAccounts";
import { usePermitted } from "@/lib/usePermissions";
import { useReadOnlyFor } from "@/lib/useReadOnly";

export default function AdoptAccountsPage() {
  const { t } = useLanguage();
  return <Suspense fallback={<Loading>{t("common.loading")}</Loading>}><AdoptContent /></Suspense>;
}

type Pick = { kind: "user" | "group"; name: string };
const keyOf = (p: Pick) => `${p.kind}:${p.name}`;

/** What a firewall has that OPNexus does not track (users and groups, with the reason for each one that cannot be taken over). Taking over writes NOTHING to the firewall. */
function AdoptContent() {
  const { t, errorMessage } = useLanguage();
  const confirmAction = useConfirm();
  const params = useSearchParams();
  const lacksRead = useMissingPermission("hosts.accounts");
  const mayRead = usePermitted("hosts.accounts");
  const lacksWrite = useMissingPermission("accounts.write");
  const readOnly = useReadOnlyFor("accounts.write");
  const [hosts, setHosts] = useState<Host[]>([]);
  const [hostId, setHostId] = useState(params.get("host") ?? "");
  const [data, setData] = useState<Unmanaged | null>(null);
  const [picked, setPicked] = useState<string[]>([]);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    if (mayRead !== true) return;
    api.listHosts().then((list) => { setHosts(list.filter((h) => h.enabled)); }).catch((e) => setError(errorMessage(e, "accounts.adopt.loadFailed")));
  }, [mayRead, errorMessage]);

  // keepError: the refresh after a failed adopt must not wipe the error that explains the failure (a stale tab: "already managed", RV33).
  const read = useCallback(async (id: string, keepError = false) => {
    if (!id) { setData(null); return; }
    setLoading(true); if (!keepError) setError(null);
    try { setData(await api.fwAccountsUnmanaged(id)); setPicked([]); }
    catch (e) { setData(null); setError(errorMessage(e, "accounts.adopt.loadFailed")); }
    finally { setLoading(false); }
  }, [errorMessage]);
  useEffect(() => { if (hostId && mayRead === true) read(hostId); }, [hostId, mayRead, read]);

  const rows: (Pick & { adoptable: boolean; reasons: string[]; detail: string; central: boolean })[] = [
    ...(data?.groups ?? []).map((g) => ({ kind: "group" as const, name: g.name, adoptable: g.adoptable, reasons: g.reasons, central: g.central_id !== null, detail: t("accounts.adopt.members", { count: g.members }) })),
    ...(data?.users ?? []).map((u) => ({ kind: "user" as const, name: u.name, adoptable: u.adoptable, reasons: u.reasons, central: u.central_id !== null,
      detail: [u.disabled ? t("accounts.fleet.disabled") : "", u.full_access ? t("accounts.fleet.fullAccess") : "", u.ssh_keys > 0 ? t("accounts.fleet.sshKeys", { count: u.ssh_keys }) : ""].filter(Boolean).join(" · ") })),
  ];
  const adoptable = rows.filter((r) => r.adoptable);

  async function adopt(items: Pick[]) {
    setBusy(true); setError(null); setNotice(null);
    let done = 0;
    try {
      // Groups first: the memberships of the accounts point at them (the list already puts them first).
      for (const item of items) { await api.adoptFwObject(hostId, item.kind, item.name); done += 1; }
      setNotice(t("accounts.adopt.done", { count: done }));
    } catch (e) { setError(errorMessage(e, "accounts.adopt.failed")); if (done > 0) setNotice(t("accounts.adopt.done", { count: done })); }
    finally { setBusy(false); await read(hostId, true); }
  }

  async function adoptAll() {
    if (!(await confirmAction(t("accounts.adopt.allConfirm", { count: adoptable.length })))) return;
    setBusy(true); setError(null); setNotice(null);
    try {
      const result = await api.adoptAllFwObjects(hostId);
      setNotice(t("accounts.adopt.allDone", { adopted: result.adopted.length, skipped: result.skipped.length }));
    } catch (e) { setError(errorMessage(e, "accounts.adopt.failed")); }
    finally { setBusy(false); await read(hostId, true); }
  }

  const lock = t("accounts.lock.write");
  return (
    <div>
      <AccountsHeader current="adopt" title={t("accounts.adopt.title")} info={t("accounts.adopt.subtitle")} />
      {!lacksRead && <WriteLockNote permission="accounts.write" what={t("permissionLock.what.accounts")} />}
      {lacksRead ? (
        <Card className="p-6"><p role="status" className="text-sm text-slate-600">{t("accounts.lock.read")}</p></Card>
      ) : (
        <Card className="space-y-4 p-5">
          <div className="flex flex-wrap items-end gap-3">
            <div className="min-w-[14rem]">
              <label htmlFor="adopt-host" className="mb-1 block text-sm font-medium text-slate-700">{t("accounts.adopt.host")}</label>
              <Select id="adopt-host" value={hostId} onChange={(e) => setHostId(e.target.value)}>
                <option value="">{t("accounts.adopt.chooseHost")}</option>
                {hosts.map((h) => <option key={h.id} value={h.id}>{h.name}</option>)}
              </Select>
            </div>
            {hostId && <Button variant="outline" onClick={() => read(hostId)} disabled={loading || busy}>{t("accounts.fleet.reload")}</Button>}
          </div>
          <p className="text-sm text-slate-500">{t("accounts.adopt.hint")}</p>
          {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
          {notice && <p role="status" className="rounded-lg bg-emerald-50 p-3 text-sm text-emerald-800">{notice}</p>}
          {loading && <Loading>{t("accounts.fleet.reading")}</Loading>}
          {data && !loading && rows.length === 0 && <EmptyState icon={Download} title={t("accounts.adopt.none")} />}
          {data && rows.length > 0 && (
            <>
              <div className="flex flex-wrap items-center gap-2">
                <PermissionLock missing={lacksWrite} text={lock}>
                  <Button disabled={readOnly || !!lacksWrite || busy || picked.length === 0} onClick={() => adopt(rows.filter((r) => picked.includes(keyOf(r))))}>{t("accounts.adopt.selected", { count: picked.length })}</Button>
                </PermissionLock>
                <PermissionLock missing={lacksWrite} text={lock}>
                  <Button variant="outline" disabled={readOnly || !!lacksWrite || busy || adoptable.length === 0} onClick={adoptAll}>{t("accounts.adopt.all")}</Button>
                </PermissionLock>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
                    <tr>
                      <th className="w-10 px-3 py-3"><span className="sr-only">{t("accounts.adopt.pick")}</span></th>
                      <th className="px-3 py-3 font-medium">{t("accounts.adopt.name")}</th>
                      <th className="px-3 py-3 font-medium">{t("accounts.adopt.kind")}</th>
                      <th className="px-3 py-3 font-medium">{t("accounts.adopt.facts")}</th>
                      <th className="px-3 py-3 font-medium">{t("accounts.adopt.reason")}</th>
                      <th className="px-3 py-3"><span className="sr-only">{t("accounts.adopt.action")}</span></th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((r) => (
                      <tr key={keyOf(r)} className="border-b border-slate-100 align-top last:border-0">
                        <td className="px-3 py-3"><input type="checkbox" aria-label={t("accounts.adopt.pickOne", { name: r.name })} disabled={!r.adoptable || busy} checked={picked.includes(keyOf(r))}
                          onChange={() => setPicked((cur) => (cur.includes(keyOf(r)) ? cur.filter((x) => x !== keyOf(r)) : [...cur, keyOf(r)]))} /></td>
                        <th scope="row" className="px-3 py-3 text-left font-medium"><span className="break-all">{r.name}</span></th>
                        <td className="px-3 py-3">{r.kind === "user" ? t("accounts.adopt.kindUser") : t("accounts.adopt.kindGroup")}</td>
                        <td className="px-3 py-3 text-slate-600">{r.detail || "—"}{r.central && r.adoptable && <Badge tone="info" className="ml-1">{t("accounts.adopt.linkExisting")}</Badge>}</td>
                        <td className="px-3 py-3">
                          {r.reasons.length === 0 ? <Badge tone="success">{t("accounts.adopt.possible")}</Badge>
                            : <ul className="space-y-0.5">{r.reasons.map((reason) => <li key={reason} className="text-slate-700">{t(`accounts.adopt.reasons.${reason}`)}</li>)}</ul>}
                        </td>
                        <td className="px-3 py-3 text-right">
                          <PermissionLock missing={lacksWrite} text={lock}>
                            <Button variant="outline" disabled={readOnly || !!lacksWrite || busy || !r.adoptable} onClick={() => adopt([r])} aria-label={t("accounts.adopt.one", { name: r.name })}>{t("adopt.button")}</Button>
                          </PermissionLock>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </Card>
      )}
    </div>
  );
}
