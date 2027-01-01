"use client";

import { useEffect, useState } from "react";
import { api, AliasLoadedCheck as Row } from "@/lib/api";
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";

/** What the firewalls actually loaded for an alias with an outside source (URL, URL table, GeoIP): the number of entries
 *  and whether OPNexus, this person or a management address is in it. Runs by itself while a change waits for its
 *  confirmation (the moment the answer matters), else on request. */
export function AliasLoadedCheck({ aliasId, pending }: { aliasId: string; pending: boolean }) {
  const { t, errorMessage } = useLanguage();
  const [rows, setRows] = useState<Row[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [asked, setAsked] = useState(0);

  useEffect(() => {
    if (!pending && asked === 0) return;
    let active = true;
    setBusy(true);
    setError(null);
    api.aliasLoadedCheck(aliasId)
      .then((data) => { if (active) setRows(data.hosts); })
      .catch((e) => { if (active) setError(errorMessage(e, "aliases.loaded.failed")); })
      .finally(() => { if (active) setBusy(false); });
    return () => { active = false; };
  }, [aliasId, pending, asked, errorMessage]);

  const hits = (rows ?? []).flatMap((row) => row.hits.map((hit) => ({ ...hit, host: row.host_name })));
  return (
    <div className="mt-2 space-y-1.5 text-xs">
      {hits.length > 0 && (
        <div role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-800">
          {hits.map((hit) => <p key={`${hit.host}-${hit.who}-${hit.address}`}>{t(`aliases.loaded.hit.${hit.who}`, { address: hit.address, host: hit.host })}</p>)}
          {pending && <p className="mt-1 font-medium">{t("aliases.loaded.doNotConfirm")}</p>}
        </div>
      )}
      {(rows ?? []).map((row) => (
        <p key={row.host_id} className={row.entries === 0 ? "text-red-700" : "text-slate-500"}>
          {row.entries === null ? t("aliases.loaded.unreadable", { host: row.host_name })
            : row.entries === 0 ? t("aliases.loaded.empty", { host: row.host_name })
              : t("aliases.loaded.entries", { host: row.host_name, count: row.entries })}
          {row.entries !== null && row.unchecked.includes("you") ? ` ${t("aliases.loaded.incomplete")}` : ""}
        </p>
      ))}
      {error && <p role="alert" className="text-red-700">{error}</p>}
      {(!pending || rows) && <Button variant="ghost" disabled={busy} loading={busy} onClick={() => setAsked((n) => n + 1)}>{t(rows ? "aliases.loaded.again" : "aliases.loaded.check")}</Button>}
    </div>
  );
}
