"use client";

// The evidence of one guarded change: effect proof, test runs, alarms, comparison, timeline.
import Link from "next/link";
import { useParams } from "next/navigation";
import { Card } from "@/components/ui/Card";
import { Loading } from "@/components/ui/Loading";
import { useLanguage } from "@/components/LanguageProvider";
import { useReadOnlyFor } from "@/lib/useReadOnly";
import { operationHref } from "@/lib/guardedChangeSubpages";
import { OperationDetail } from "@/components/guarded-change/OperationDetail";
import { useOperation } from "@/components/guarded-change/pages";

export default function EvidencePage() {
  const { t } = useLanguage();
  const id = String(useParams()?.id ?? "");
  const readOnly = useReadOnlyFor("guarded_change.operate");
  const { ops, error, reload } = useOperation(id);
  return <div className="space-y-4">
    <p><Link className="text-sm font-medium text-sky-700 underline" href={operationHref(id)}>{t("guarded_change.basic.backToResult")}</Link></p>
    {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
    {!ops ? !error && <Loading className="py-8">{t("guarded_change.loading")}</Loading>
      : ops.map(o => <Card key={o.id} className="p-4"><OperationDetail op={o} readOnly={readOnly} onChanged={reload} part="evidence" /></Card>)}
  </div>;
}
