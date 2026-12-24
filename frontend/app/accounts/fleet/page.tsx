"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { AccountsHeader } from "@/components/accounts/AccountsHeader";
import { Badge, BadgeTone } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { EmptyState } from "@/components/ui/EmptyState";
import { FilterBar } from "@/components/ui/FilterBar";
import { Loading } from "@/components/ui/Loading";
import { ScrollRow } from "@/components/ui/ScrollRow";
import { useMissingPermission } from "@/components/ui/PermissionLock";
import { api } from "@/lib/api";
import { usePermitted } from "@/lib/usePermissions";
import { deviationRank, FleetCell, FleetHost, FleetHostStatus, FwFleet, needsAttention } from "@/lib/fwAccounts";
import { LayoutGrid } from "lucide-react";

const HOST_TONE: Record<FleetHostStatus, BadgeTone> = { ok: "success", forbidden: "danger", unsupported: "neutral", unreadable: "danger", too_large: "warning" };

function Cell({ cell, missing = false }: { cell: FleetCell | undefined; missing?: boolean }) {
  const { t } = useLanguage();
  // OPNexus rolled the account out here and it is gone: not "no account here" but a deviation (the list says "deviates" too)
  if (!cell && missing) return <Badge tone="warning">{t("accounts.fleet.missing")}</Badge>;
  if (!cell) return <span className="text-slate-400"><span aria-hidden="true">—</span><span className="sr-only">{t("accounts.fleet.absent")}</span></span>;
  return (
    <ul className="flex flex-wrap gap-1" aria-label={t("accounts.fleet.cellLabel")}>
      {cell.system && <li><Badge tone="neutral">{t("accounts.fleet.system")}</Badge></li>}
      {cell.disabled && <li><Badge tone="neutral">{t("accounts.fleet.disabled")}</Badge></li>}
      {cell.expired && <li><Badge tone="warning">{t("accounts.fleet.expired")}</Badge></li>}
      {cell.full_access && <li><Badge tone="danger">{t("accounts.fleet.fullAccess")}</Badge></li>}
      {cell.ssh_keys > 0 && <li><Badge tone="info">{t("accounts.fleet.sshKeys", { count: cell.ssh_keys })}</Badge></li>}
      {cell.deviates === true && <li><Badge tone="warning">{t("accounts.fleet.deviates")}</Badge></li>}
      {cell.via_ha_sync && <li><Badge tone="info">{t("accounts.fleet.viaHaSync")}</Badge></li>}
      {cell.password_present !== null && <li><Badge tone="neutral">{cell.password_present ? t("accounts.fleet.passwordPresent") : t("accounts.fleet.passwordNone")}</Badge></li>}
      {cell.otp_present !== null && <li><Badge tone="neutral">{cell.otp_present ? t("accounts.fleet.otpPresent") : t("accounts.fleet.otpNone")}</Badge></li>}
      {cell.api_key_count !== null && cell.api_key_count > 0 && <li><Badge tone="neutral">{t("accounts.fleet.apiKeys", { count: cell.api_key_count })}</Badge></li>}
    </ul>
  );
}

/** The accounts of every firewall side by side (read only, nothing is stored): who has an account where, whether it deviates from the central object, what the firewall holds as facts. */
export default function AccountsFleetPage() {
  const { t, errorMessage } = useLanguage();
  const lacksRead = useMissingPermission("hosts.accounts");
  const mayRead = usePermitted("hosts.accounts");
  const [fleet, setFleet] = useState<FwFleet | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [onlyAttention, setOnlyAttention] = useState(false);

  async function load() {
    setError(null);
    try { setFleet(await api.fwAccountsFleet()); } catch (e) { setError(errorMessage(e, "accounts.fleet.loadFailed")); }
  }
  useEffect(() => {
    if (mayRead !== true) return;
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mayRead]);

  const rows = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return (fleet?.accounts ?? [])
      .filter((a) => (!needle || a.name.toLowerCase().includes(needle)) && (!onlyAttention || needsAttention(a)))
      .sort((a, b) => deviationRank(a) - deviationRank(b) || a.name.localeCompare(b.name));
  }, [fleet, query, onlyAttention]);

  const hostHeader = (h: FleetHost) => (
    <th key={h.id} scope="col" className="min-w-[10rem] px-3 py-3 font-medium align-top">
      <span className="break-all">{h.name}</span>
      <span className="mt-1 flex flex-wrap gap-1 font-normal normal-case"><Badge tone={HOST_TONE[h.status]}>{t(`accounts.fleet.hostStatus.${h.status}`)}</Badge>{h.ha_sync_role === "receiver" && <Badge tone="info">{t("accounts.fleet.viaHaSync")}</Badge>}</span>
      {h.status === "ok" && <span className="mt-1 block text-xs font-normal normal-case text-slate-500">{t("accounts.fleet.accountCount", { count: h.accounts })}</span>}
    </th>
  );

  return (
    <div>
      <AccountsHeader current="fleet" title={t("accounts.fleet.title")} info={t("accounts.fleet.subtitle")} actions={!lacksRead && <Button variant="outline" onClick={load}>{t("accounts.fleet.reload")}</Button>} />
      {lacksRead ? (
        <Card className="p-6"><p role="status" className="text-sm text-slate-600">{t("accounts.lock.read")}</p></Card>
      ) : (
        <Card className="space-y-4 p-5">
          {error && <div><p role="alert" className="text-sm text-red-600">{error}</p><Button variant="ghost" onClick={load}>{t("rules.retry")}</Button></div>}
          {!fleet && !error && <Loading>{t("accounts.fleet.reading")}</Loading>}
          {fleet && (
            <>
              <FilterBar
                search={{ value: query, onChange: setQuery, placeholder: t("accounts.list.search"), label: t("accounts.list.search") }}
                segment={<label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={onlyAttention} onChange={(e) => setOnlyAttention(e.target.checked)} />{t("accounts.fleet.onlyAttention")}</label>}
                onReset={() => { setQuery(""); setOnlyAttention(false); }}
              />
              {fleet.truncated && <p role="note" className="rounded-lg bg-flame-50 p-3 text-sm text-flame-800">{t("accounts.fleet.truncated")}</p>}
              {fleet.hosts.some((h) => h.status !== "ok") && <p className="text-xs text-slate-500">{t("accounts.fleet.statusHint")}</p>}
              {rows.length === 0 ? (
                <EmptyState icon={LayoutGrid} title={t("accounts.fleet.none")} />
              ) : (
                <ScrollRow layout="block" label={t("accounts.fleet.title")} hint={t("common.scrollHint")} hintPosition="top" fadeFrom="from-[rgb(var(--surface))]">
                  <table className="w-full text-left text-sm">
                    <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
                      <tr>
                        <th scope="col" className="sticky left-0 min-w-[7rem] max-w-[8.75rem] bg-slate-50 px-3 py-3 font-medium align-top md:min-w-[12rem] md:max-w-none">{t("accounts.fleet.columnUser")}</th>
                        {fleet.hosts.map(hostHeader)}
                      </tr>
                    </thead>
                    <tbody>
                      {rows.map((a) => (
                        <tr key={a.name} className="border-b border-slate-100 align-top last:border-0">
                          <th scope="row" className="sticky left-0 max-w-[8.75rem] bg-white px-3 py-3 text-left font-medium md:max-w-none">
                            {a.central_id
                              ? <Link href={`/accounts/${a.central_id}`} className="break-all text-brand-600 hover:underline">{a.name}</Link>
                              : <span className="break-all">{a.name}</span>}
                            {!a.central_id && <Badge tone="warning" className="ml-2">{t("accounts.fleet.unmanaged")}</Badge>}
                          </th>
                          {fleet.hosts.map((h) => <td key={h.id} className="px-3 py-3"><Cell cell={a.hosts[h.id]} missing={a.missing_on?.includes(h.id)} /></td>)}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </ScrollRow>
              )}
              {rows.some((a) => !a.central_id) && <p className="text-sm text-slate-600">{t("accounts.fleet.adoptHint")} <Link href="/accounts/adopt" className="text-brand-600 underline">{t("accounts.subpages.adopt")}</Link></p>}
            </>
          )}
        </Card>
      )}
    </div>
  );
}
