"use client";

// All guarded changes; one row per operation, a rollout as one row.
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { Card } from "@/components/ui/Card";
import { Loading } from "@/components/ui/Loading";
import { useLanguage } from "@/components/LanguageProvider";
import { operationHref } from "@/lib/guardedChangeSubpages";
import { OperationsTab } from "@/components/guarded-change/OperationsTab";
import { queryParam, useOperations } from "@/components/guarded-change/pages";

export default function HistoryPage() {
  const { t, errorMessage } = useLanguage();
  const router = useRouter();
  const [host, setHost] = useState<string | undefined>(undefined);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => { setHost(queryParam("host") ?? undefined); }, []);
  const ops = useOperations(e => setError(errorMessage(e, "guarded_change.loadFailed")));
  return <div className="space-y-4">
    {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
    {!ops ? <Loading className="py-8">{t("guarded_change.loading")}</Loading>
      : <Card className="p-4"><OperationsTab ops={ops} hostId={host} onOpen={g => router.push(operationHref(g.first.id))} /></Card>}
  </div>;
}
