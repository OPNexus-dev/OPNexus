"use client";

import { AlertTriangle, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { FieldGroup, Input, Select } from "@/components/ui/Field";
import { api, Host } from "@/lib/api";
import { FwPrivilege } from "@/lib/fwAccounts";

/**
 * The rights of an account or a group: a searchable multiselect over the catalogue of ONE firewall (the person chooses which one; OPNsense versions
 * differ a little). A right with the authority "unrestricted" carries a warning badge, an "administrative" one a quieter one. A chosen right that the
 * catalogue does not know stays in the list (as "not on this firewall") so it can be taken out; the rollout check blocks a firewall that lacks it.
 */
export function RightsPicker({ hosts, value, onChange, preferredHostIds = [] }: { hosts: Host[]; value: string[]; onChange: (next: string[]) => void; preferredHostIds?: string[] }) {
  const { t, errorMessage } = useLanguage();
  const usable = useMemo(() => hosts.filter((h) => h.enabled), [hosts]);
  const first = useMemo(() => (usable.find((h) => preferredHostIds.includes(h.id)) ?? usable[0])?.id ?? "", [usable, preferredHostIds]);
  const [hostId, setHostId] = useState("");
  const [catalogue, setCatalogue] = useState<FwPrivilege[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const chosen = hostId || first;

  useEffect(() => {
    if (!chosen) return;
    let active = true;
    setCatalogue(null); setError(null);
    api.fwPrivileges(chosen)
      .then((data) => { if (active) setCatalogue(data.privileges); })
      .catch((e) => { if (active) setError(errorMessage(e, "accounts.rights.loadFailed")); });
    return () => { active = false; };
  }, [chosen, errorMessage]);

  const byId = useMemo(() => new Map((catalogue ?? []).map((p) => [p.id, p])), [catalogue]);
  const needle = query.trim().toLowerCase();
  const shown = (catalogue ?? []).filter((p) => !needle || p.id.toLowerCase().includes(needle) || p.name.toLowerCase().includes(needle));
  const toggle = (id: string) => onChange(value.includes(id) ? value.filter((v) => v !== id) : [...value, id].sort());
  const authorityBadge = (authority: string) =>
    authority === "unrestricted" ? <Badge tone="danger"><AlertTriangle size={12} aria-hidden="true" />{t("accounts.rights.unrestricted")}</Badge>
      : authority === "administrative" ? <Badge tone="warning">{t("accounts.rights.administrative")}</Badge> : null;

  return (
    <FieldGroup label={t("accounts.rights.label")} hint={t("accounts.rights.hint")}>
      <div className="space-y-3 rounded-lg border border-slate-200 p-3">
        {usable.length > 0 && (
          <div className="flex flex-wrap items-center gap-2">
            <label className="text-xs text-slate-500" htmlFor="rights-catalogue-host">{t("accounts.rights.catalogueOf")}</label>
            <Select id="rights-catalogue-host" className="!w-auto min-w-[10rem]" aria-label={t("accounts.rights.catalogueOf")} value={chosen} onChange={(e) => setHostId(e.target.value)}>
              {usable.map((h) => <option key={h.id} value={h.id}>{h.name}</option>)}
            </Select>
          </div>
        )}
        {value.length > 0 && (
          <ul className="flex flex-wrap gap-1.5" aria-label={t("accounts.rights.chosen")}>
            {value.map((id) => {
              const known = byId.get(id);
              return (
                <li key={id}>
                  <Badge tone={known?.authority === "unrestricted" ? "danger" : "info"} className="max-w-full">
                    <span className="break-all">{known?.name ?? id}</span>
                    {catalogue && !known && <span className="font-normal">{t("accounts.rights.notOnHost")}</span>}
                    <button type="button" onClick={() => toggle(id)} aria-label={t("accounts.rights.remove", { name: known?.name ?? id })} className="rounded-full hover:bg-black/10"><X size={12} aria-hidden="true" /></button>
                  </Badge>
                </li>
              );
            })}
          </ul>
        )}
        {value.length === 0 && <p className="text-sm text-slate-500">{t("accounts.rights.none")}</p>}
        <Input type="search" aria-label={t("accounts.rights.search")} placeholder={t("accounts.rights.search")} value={query} onChange={(e) => setQuery(e.target.value)} disabled={!catalogue} />
        {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
        {chosen && !catalogue && !error && <p className="text-sm text-slate-500">{t("accounts.rights.loading")}</p>}
        {usable.length === 0 && <p className="text-sm text-slate-500">{t("accounts.rights.noHost")}</p>}
        {catalogue && (
          <ul className="max-h-56 space-y-1 overflow-y-auto pr-1" aria-label={t("accounts.rights.catalogue")}>
            {shown.length === 0 && <li className="text-sm text-slate-500">{t("accounts.rights.noMatch")}</li>}
            {shown.map((p) => (
              <li key={p.id}>
                <label className="flex flex-wrap items-center gap-2 text-sm text-slate-700">
                  <input type="checkbox" checked={value.includes(p.id)} onChange={() => toggle(p.id)} />
                  <span className="break-all">{p.name}</span>
                  <span className="break-all text-xs text-slate-400">{p.id}</span>
                  {authorityBadge(p.authority)}
                </label>
              </li>
            ))}
          </ul>
        )}
      </div>
    </FieldGroup>
  );
}
