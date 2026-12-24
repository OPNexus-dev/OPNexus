"use client";

import { useEffect, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { Loading } from "@/components/ui/Loading";
import { api } from "@/lib/api";
import { FwAccountInput, FwAccountSnapshot, FwGroupInput, FwGroupSnapshot, FwKind, FwRevision, networksText, parseNetworks } from "@/lib/fwAccounts";

type Revision = FwRevision<FwAccountSnapshot> | FwRevision<FwGroupSnapshot>;

/** Every saved version of the draft, newest first. "Use as draft" fills the editor with that version (nothing is saved until the person saves). */
export function FwRevisions({ kind, id, reloadKey, disabled, onRestoreAccount, onRestoreGroup }: {
  kind: FwKind; id: string; reloadKey?: string; disabled?: boolean;
  onRestoreAccount?: (snapshot: FwAccountInput) => void; onRestoreGroup?: (snapshot: FwGroupInput) => void;
}) {
  const { t, ts, errorMessage, locale } = useLanguage();
  const [revisions, setRevisions] = useState<Revision[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    (kind === "account" ? api.fwAccountRevisions(id) : api.fwGroupRevisions(id))
      .then((data) => { if (active) { setRevisions(data); setError(null); } })
      .catch((e) => { if (active) setError(errorMessage(e, "accounts.history.loadFailed")); });
    return () => { active = false; };
  }, [kind, id, reloadKey, errorMessage]);

  if (error) return <p role="alert" className="text-sm text-red-600">{error}</p>;
  if (!revisions) return <Loading>{t("common.loading")}</Loading>;
  if (revisions.length === 0) return <p className="py-3 text-sm text-slate-500">{t("categories.noHistory")}</p>;
  return (
    <ol className="space-y-3">
      {revisions.map((r, i) => {
        const snap = r.snapshot as FwAccountSnapshot & FwGroupSnapshot;
        return (
          <li key={r.id} className="rounded-xl border border-slate-200 p-3 text-sm">
            <div className="flex flex-wrap justify-between gap-2"><strong>{t("review.version", { n: revisions.length - i })}</strong><span className="text-slate-500">{new Date(r.created_at).toLocaleString(locale)}</span></div>
            <p className="mt-1 text-slate-500">{ts(r.note)}</p>
            <p className="my-2 break-words">
              {kind === "account" ? snap.username : snap.name} · {t("accounts.list.rightsCount", { count: (snap.privileges ?? []).length })}
              {kind === "account" ? ` · ${t("accounts.history.keys", { count: (snap.ssh_keys ?? []).length })}` : ""}
              {kind === "group" && networksText(snap.source_networks) ? ` · ${networksText(snap.source_networks).split("\n").join(", ")}` : ""}
            </p>
            <Button variant="ghost" disabled={disabled} onClick={() => (kind === "account" ? onRestoreAccount?.(snap as FwAccountInput) : onRestoreGroup?.({ ...(snap as FwGroupInput), source_networks: parseNetworks(networksText(snap.source_networks)) }))}>
              {t("review.adoptAsDraft")}
            </Button>
          </li>
        );
      })}
    </ol>
  );
}
